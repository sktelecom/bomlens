#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# test-web-ui.sh — No-Docker contract tests for the web UI server (docker/web/server.py).
#
# Runs the stdlib HTTP server standalone (SBOM_OUTPUT_DIR points at a temp dir) and
# exercises the endpoints the browser depends on — most importantly the file-upload
# round-trip (POST /upload), which the rest of the test suite never covered and
# where a regression surfaces as the UI's "upload failed: Failed to fetch". No
# Docker, no network: pure python3 + curl, so it runs in CI.
set -u

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SERVER="$ROOT_DIR/docker/web/server.py"
PORT="${WEB_UI_TEST_PORT:-18099}"
BASE="http://127.0.0.1:${PORT}"
PASS=0
FAIL=0

pass() { echo "  PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "  FAIL: $1"; [ -n "${2:-}" ] && echo "        $2"; FAIL=$((FAIL + 1)); }
# pass_lines <file>: shows what a Python block printed and counts each
# "PASS-LINE: <text>" line in it as a pass of its own.
pass_lines() {
    local line
    while IFS= read -r line; do
        case "$line" in "PASS-LINE: "*) pass "${line#PASS-LINE: }" ;; *) printf '%s\n' "$line" ;; esac
    done < "$1"
}

command -v python3 >/dev/null 2>&1 || { echo "[ERROR] python3 required"; exit 1; }
command -v curl >/dev/null 2>&1 || { echo "[ERROR] curl required"; exit 1; }

WORK="$(mktemp -d)"
OUT="$WORK/out"; mkdir -p "$OUT"
# The guard-state folder a launcher mounts, where the server keeps the mode of
# each SBOM a scan wrote (record_file_mode). Shared by the server and the
# helper processes below, so a mode one of them records is read by the other.
# A section that needs its own sets BOMLENS_STATE_DIR itself.
export BOMLENS_STATE_DIR="$WORK/state"; mkdir -p "$BOMLENS_STATE_DIR"
# Every server here runs as on a host, wherever the tests run (in a CI
# container too): only the section that tests the container case sets its own
# marker. SBOM_CONTAINER_MARKERS replaces the whole in-container check.
export SBOM_CONTAINER_MARKERS="$WORK/no-such-container-marker"
SRV_PID=""
cleanup() { [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null; rm -rf "$WORK"; }
trap cleanup EXIT

echo "== starting server.py standalone (SBOM_OUTPUT_DIR=$OUT, port $PORT) =="
# An extra --mount scan target, as bomlens.sh --ui --mount would pass it:
# "<container path>|<host path>" (one per line). A bogus second entry must be
# dropped with a warning, not break startup.
SCANROOT="$WORK/scanroot"; mkdir -p "$SCANROOT/etc"
SBOM_OUTPUT_DIR="$OUT" UI_PORT="$PORT" SBOM_UI_HOST_DIR="$WORK" \
    SBOM_UI_SCAN_ROOTS="$SCANROOT|/host/mounted
/does-not-exist|/host/bogus" \
    python3 "$SERVER" > "$WORK/server.log" 2>&1 &
SRV_PID=$!
disown "$SRV_PID" 2>/dev/null || true  # silence the job-control "Terminated" notice on cleanup

# Readiness via an API endpoint, not the SPA: the built dist lives at
# docker/web/frontend/dist in the source tree (the container copies it next to
# server.py), so static serving is only wired up in the image. This test covers
# the API/upload contract.
ready=0
for _ in $(seq 1 30); do
    if curl -fsS "$BASE/capabilities" >/dev/null 2>&1; then ready=1; break; fi
    kill -0 "$SRV_PID" 2>/dev/null || { echo "[ERROR] server exited early:"; cat "$WORK/server.log"; exit 1; }
    sleep 0.3
done
[ "$ready" = 1 ] && pass "server is up and answering the API" || { fail "server did not become ready" "$(tail -5 "$WORK/server.log")"; exit 1; }

echo "== capabilities + results contract =="
caps=$(curl -fsS "$BASE/capabilities" 2>/dev/null)
if echo "$caps" | python3 -c "import sys,json;d=json.load(sys.stdin);assert all(k in d for k in('firmware','docker','scanoss','aibom','firmwareSibling','aibomSibling','deepCve','deepCveSibling','reachability','version'))" 2>/dev/null; then
    pass "/capabilities reports firmware, docker, scanoss, aibom, deepCve (+ sibling), reachability flags and the image version"
else
    fail "/capabilities missing expected keys" "$caps"
fi
if curl -fsS "$BASE/results" 2>/dev/null | python3 -c "import sys,json;assert isinstance(json.load(sys.stdin),list)" 2>/dev/null; then
    pass "/results returns a JSON array"
else
    fail "/results is not a JSON array"
fi
# Extra --mount scan targets are surfaced (path + host label); the entry whose
# container path does not exist is dropped.
if echo "$caps" | SCANROOT="$SCANROOT" python3 -c "
import sys, json, os
roots = json.load(sys.stdin).get('scanRoots')
assert roots == [{'path': os.environ['SCANROOT'], 'hostPath': '/host/mounted'}], roots
" 2>/dev/null; then
    pass "/capabilities lists the valid scan root and drops the bogus one"
else
    fail "/capabilities scanRoots wrong" "$caps"
fi

echo "== folder info, same-name check and cancelled rows =="
mkdir -p "$SCANROOT/proj" "$SCANROOT/multi/a" "$SCANROOT/multi/b" "$WORK/elsewhere"
echo '<project><version>3.2.1</version></project>' > "$SCANROOT/proj/pom.xml"
echo '{}' > "$SCANROOT/multi/a/package.json"
echo '{}' > "$SCANROOT/multi/b/package.json"
ln -s "$WORK/elsewhere" "$SCANROOT/escape"
info=$(curl -fsS "$BASE/project-info?source=rootfs-dir&target=$SCANROOT/proj" 2>/dev/null)
if echo "$info" | python3 -c "import sys,json;d=json.load(sys.stdin);assert d['version']=='3.2.1' and d['versionFrom']=='pom.xml' and d['hasManifest'] is True and d['subProjects']==[], d" 2>/dev/null; then
    pass "/project-info reads the version from the folder's pom.xml"
else
    fail "/project-info version" "$info"
fi
info=$(curl -fsS "$BASE/project-info?source=rootfs-dir&target=$SCANROOT/multi" 2>/dev/null)
if echo "$info" | python3 -c "import sys,json;d=json.load(sys.stdin);assert d['hasManifest'] is False and d['subProjects']==['a','b'], d" 2>/dev/null; then
    pass "/project-info lists the projects a manifest-less folder would merge"
else
    fail "/project-info sub-projects" "$info"
fi
mkdir -p "$SCANROOT/both" "$SCANROOT/kts" "$SCANROOT/linked"
echo '<project/>' > "$SCANROOT/both/pom.xml"; echo "" > "$SCANROOT/both/build.gradle"
echo "" > "$SCANROOT/kts/build.gradle.kts"
ln -s "$SCANROOT/both/pom.xml" "$SCANROOT/linked/pom.xml"
bt() { curl -fsS "$BASE/project-info?source=rootfs-dir&target=$SCANROOT/$1" | python3 -c "import sys,json;print(json.dumps(json.load(sys.stdin)['buildTools'],sort_keys=True))"; }
if [ "$(bt both)" = '{"gradle": true, "maven": true}' ] && [ "$(bt kts)" = '{"gradle": true, "maven": false}' ] \
   && [ "$(bt proj)" = '{"gradle": false, "maven": true}' ] && [ "$(bt multi)" = '{"gradle": false, "maven": false}' ] \
   && [ "$(bt linked)" = '{"gradle": false, "maven": false}' ]; then
    pass "/project-info buildTools reports pom.xml and build.gradle(.kts) directly in the folder, not through a link"
else
    fail "/project-info buildTools" "both=$(bt both) kts=$(bt kts) proj=$(bt proj) multi=$(bt multi) linked=$(bt linked)"
fi
info=$(curl -fsS "$BASE/project-info?source=rootfs-dir&target=$SCANROOT/proj" 2>/dev/null)
if echo "$info" | python3 -c "import sys,json;d=json.load(sys.stdin);assert d['otherScanRunning'] is False and 'engineMemoryLowGb' not in d, d" 2>/dev/null; then
    pass "/project-info adds no memory warning when the engine cannot be asked"
else
    fail "/project-info without an engine" "$info"
fi
# The memory warning against a fake docker: 3 GiB warns, 4 GiB and an unreadable answer do not,
# a folder without Maven or Gradle never asks, and a running scan is reported.
mkdir -p "$WORK/memfake"
cat > "$WORK/memfake/docker" <<'STUB'
#!/bin/sh
[ "$1" = info ] || exit 1
[ -n "$FAKE_MEM" ] && { echo "$FAKE_MEM"; exit 0; }
exit 1
STUB
chmod +x "$WORK/memfake/docker"
touch "$WORK/memfake/sock"
mem_check() {  # mem_check <MemTotal bytes or empty> -> prints the advisory as JSON
    PATH="$WORK/memfake:$PATH" SBOM_DOCKER_SOCK="$WORK/memfake/sock" FAKE_MEM="$1" \
        SBOM_OUTPUT_DIR="$OUT" python3 -I - "$ROOT_DIR" <<'PY'
import json, os, sys
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
print(json.dumps(server.prescan_advisory({"buildTools": {"maven": True, "gradle": False}}), sort_keys=True))
print(json.dumps(server.prescan_advisory({"buildTools": {"maven": False, "gradle": False}}), sort_keys=True))
server._scan_active.add("x_1")
print(json.dumps(server.prescan_advisory({"buildTools": {"maven": False, "gradle": True}}), sort_keys=True))
PY
}
m3=$(mem_check 3221225472); m4=$(mem_check 4294967296); mx=$(mem_check "")
if [ "$(echo "$m3" | sed -n 1p)" = '{"engineMemoryLowGb": 3, "otherScanRunning": false}' ] \
   && [ "$(echo "$m3" | sed -n 2p)" = '{"otherScanRunning": false}' ] \
   && [ "$(echo "$m3" | sed -n 3p)" = '{"engineMemoryLowGb": 3, "otherScanRunning": true}' ] \
   && [ "$(echo "$m4" | sed -n 1p)" = '{"otherScanRunning": false}' ] \
   && [ "$(echo "$mx" | sed -n 1p)" = '{"otherScanRunning": false}' ]; then
    pass "the pre-scan check warns below 3.5 GiB of engine memory for Maven or Gradle only, and reports a running scan"
else
    fail "pre-scan memory advisory" "3GiB=$m3 4GiB=$m4 unreadable=$mx"
fi
for bad in "$SCANROOT/escape" "$SCANROOT/../elsewhere" "/etc" "../../etc" "$SCANROOT/nope"; do
    code=$(curl -s -o /dev/null -w '%{http_code}' --get --data-urlencode "target=$bad" --data-urlencode "source=rootfs-dir" "$BASE/project-info")
    [ "$code" = "404" ] || fail "/project-info answered $code for $bad"
done
pass "/project-info refuses a link out, .., a system path and a missing folder"
code=$(curl -s -o /dev/null -w '%{http_code}' -H "Origin: http://evil.example" "$BASE/project-info?source=current-dir")
[ "$code" = "403" ] && pass "/project-info checks the request origin" || fail "/project-info origin check answered $code"

mkdir -p "$OUT/exist_1.0"
echo '{"bomFormat":"CycloneDX","metadata":{"component":{"name":"exist","version":"1.0"}},"components":[]}' > "$OUT/exist_1.0/exist_1.0_bom.json"
ex=$(curl -fsS "$BASE/scan-exists?project=exist&version=1.0" 2>/dev/null)
ne=$(curl -fsS "$BASE/scan-exists?project=nothere&version=1.0" 2>/dev/null)
if echo "$ex" | python3 -c "import sys,json;assert json.load(sys.stdin)['exists'] is True" 2>/dev/null \
   && echo "$ne" | python3 -c "import sys,json;assert json.load(sys.stdin)['exists'] is False" 2>/dev/null; then
    pass "/scan-exists says whether a finished scan of that name is in the results"
else
    fail "/scan-exists" "$ex $ne"
fi
code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/scan-exists?project=&version=1")
[ "$code" = "400" ] && pass "/scan-exists needs a project and a version" || fail "/scan-exists without a project answered $code"

mkdir -p "$OUT/.cancelled"
echo '{"project":"gone","version":"2.0","source":"scan-target-src","sourceLabel":"/h/gone","cancelledAt":1700000000}' > "$OUT/.cancelled/gone_2.0.json"
if curl -fsS "$BASE/scans" 2>/dev/null | python3 -c "
import sys, json
rows = [r for r in json.load(sys.stdin) if r['id'] == 'gone_2.0']
assert len(rows) == 1 and rows[0]['cancelled'] is True and rows[0]['components'] == 0 and rows[0]['project'] == 'gone', rows
" 2>/dev/null; then
    pass "/scans lists a cancelled scan from its record, with no run folder"
else
    fail "/scans cancelled row missing"
fi
curl -fsS -X POST "$BASE/scan-delete?id=gone_2.0" >/dev/null 2>&1
if [ ! -e "$OUT/.cancelled/gone_2.0.json" ]; then
    pass "deleting a cancelled row removes its record"
else
    fail "cancelled record survived scan-delete"
fi
rm -rf "$OUT/exist_1.0" "$OUT/.cancelled" "$SCANROOT/proj" "$SCANROOT/multi" "$SCANROOT/escape"

echo "== sibling docker-run dispatch is allowlist-guarded =="
# Firmware/AI scans hand the job to a dedicated image via a sibling `docker run`.
# Every user-influenced value (image ref, MODE, MODEL_ID, project/version env)
# must pass an allowlist/sanitizer before it reaches the command line, so a
# crafted request can never smuggle a docker-run flag or shell metacharacter.
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

# Image ref allowlist: no leading '-', no whitespace, no flag smuggling.
assert server._valid_image_ref("ghcr.io/sktelecom/bomlens-aibom:1.5.0")
assert not server._valid_image_ref("-v/etc:/etc")
assert not server._valid_image_ref("img with space")
assert not server._valid_image_ref("")

# Model id allowlist (HuggingFace owner/name); reject traversal/flags.
assert server._valid_model_id("openai/clip-vit-base")
assert server._valid_model_id("bert-base-uncased")
assert not server._valid_model_id("../etc/passwd")
assert not server._valid_model_id("--privileged")
assert not server._valid_model_id("a b")

# Free-text env values are stripped to a bounded, flag-safe token.
assert server._env_flag_value("ok-name_1.0") == "ok-name_1.0"
assert ";" not in server._env_flag_value("a;rm -rf /")
assert "$" not in server._env_flag_value("$(whoami)")
assert "`" not in server._env_flag_value("`id`")
assert len(server._env_flag_value("x" * 5000)) <= 256

# The sibling shares files via --volumes-from THIS container, not a host bind: the
# output dir and firmware upload are CONTAINER paths, gated by containment
# (_path_under) so a traversal-crafted path cannot escape OUTPUT_DIR / UPLOAD_DIR.
assert server._path_under(server.OUTPUT_DIR + "/run_1", server.OUTPUT_DIR)
assert server._path_under(server.OUTPUT_DIR, server.OUTPUT_DIR)                 # equal ok
assert server._path_under(server.UPLOAD_DIR + "/tok/fw.bin", server.UPLOAD_DIR)
assert not server._path_under("/etc/passwd", server.OUTPUT_DIR)                 # outside
assert not server._path_under(server.OUTPUT_DIR + "/../etc", server.OUTPUT_DIR) # traversal escapes
assert not server._path_under("/tmp/evil", server.UPLOAD_DIR)
# self id: reads /proc/self/mountinfo, falls back to $HOSTNAME; always a str.
assert isinstance(server._self_container_id(), str)

run_out = server.OUTPUT_DIR + "/run_1"
up_file = server.UPLOAD_DIR + "/tok/fw.bin"

# Deterministic self id so the sibling launch does not depend on the test host.
server._self_container_id = lambda: "selfcid000000"
# The mounts themselves are tested on their own below (_sibling_scan_mounts
# against folders laid out like each launcher's); here the folders the
# sibling asks for are recorded, and one stand-in --mount is returned.
_scan_wanted, _scan_guard = [], []
def _fake_scan_mounts(cid, wanted, why=None, **kw):
    _scan_wanted.append((cid, list(wanted)))
    _scan_guard.append(kw.get("guard_state", False))
    return ["--mount", 'type=bind,"source=/h/run","target=%s"' % wanted[0][0]]
server._sibling_scan_mounts = _fake_scan_mounts

# A hostile project name reaches docker run only as a sanitized -e value, and
# an out-of-allowlist mode is refused outright (returns -1 without launching).
captured = {}
def fake_stream(args, on_log, on_progress=None, cancel=None, container=None, env=None,
                on_deepcve_progress=None):
    captured["args"] = args
    captured["container"] = container
    captured["env"] = env
    return 0
server._stream_cmd = fake_stream
server._sibling_image_present = lambda image: True
# This section tests dispatch/allowlisting, not the background refresh (that has
# its own section below with a fake docker on PATH) — stub it to a no-op so an
# "already present" image never shells out to a real `docker pull` here.
server.refresh_sibling_image_quietly = lambda *a, **k: None

rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-aibom:1.5.0", "AIBOM", run_out,
    lambda ln: None, model_id="openai/clip",
    extra_env={"PROJECT_NAME": "a;rm -rf /", "PROJECT_VERSION": "1.0"},
)
assert rc == 0, rc
args = captured["args"]
# The PROJECT_NAME value reaches docker run only as one sanitized -e element
# (shell metacharacters stripped); it can never split into a new flag.
pname = [a for a in args if a.startswith("PROJECT_NAME=")][0]
assert not any(c in pname for c in ";`$&|<>\n"), pname
assert "MODE=AIBOM" in args and "MODEL_ID=openai/clip" in args, args
assert "ghcr.io/sktelecom/bomlens-aibom:1.5.0" in args, args
# The sibling runs the same entrypoint, which defaults UPLOAD_ENABLED to true and
# exits 1 without credentials — so without this the scan reports failure despite
# generating every artifact. With no upload configured the sibling must be told
# generate-only, and no credential may reach the argv.
assert "UPLOAD_ENABLED=false" in args, args
assert not any(a.startswith("API_KEY") for a in args), args
# With an upload configured, the destination is forwarded but the secret API key
# rides the subprocess env (name-only `-e API_KEY`), never the argv / `ps`.
captured.clear()
server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-aibom:1.5.0", "AIBOM", run_out,
    lambda ln: None, model_id="openai/clip",
    extra_env={"PROJECT_NAME": "p", "PROJECT_VERSION": "1.0", "UPLOAD_ENABLED": "true",
               "UPLOAD_TARGET": "dependency-track", "API_URL": "https://dt.example",
               "API_KEY": "s3cr3t-should-not-appear"},
)
uargs = captured["args"]
assert "UPLOAD_ENABLED=true" in uargs, uargs
assert "UPLOAD_TARGET=dependency-track" in uargs and "API_URL=https://dt.example" in uargs, uargs
assert "API_KEY" in uargs and not any(a.startswith("API_KEY=") for a in uargs), uargs
assert "s3cr3t-should-not-appear" not in " ".join(uargs), "upload secret leaked onto the argv"
assert (captured["env"] or {}).get("API_KEY") == "s3cr3t-should-not-appear", "subprocess env must carry the key for name-only -e"
# Not --volumes-from (which would hand over the whole start folder and every
# added folder) and not a -v host path: the narrowed --mount list of this
# container's own mounts, before the image. The run dir is the workdir and
# HOST_OUTPUT_DIR (container paths).
assert "--volumes-from" not in args, args
_fm = 'type=bind,"source=/h/run","target=%s"' % run_out
assert args[args.index(_fm) - 1] == "--mount", args
assert args.index(_fm) < args.index("ghcr.io/sktelecom/bomlens-aibom:1.5.0"), args
assert _scan_wanted[-1] == ("selfcid000000", [(run_out, False)]), _scan_wanted[-1]
assert not any(a.endswith(":/host-output") for a in args), args
assert ("HOST_OUTPUT_DIR=%s" % run_out) in args, args
assert args[args.index("-w") + 1] == run_out, args

# The Docker socket goes only to the sibling modes that use the engine (SOURCE
# starts its cdxgen container, IMAGE reads the image from the engine). Every
# other mode gets /dev/null over the socket path, so the socket this container
# has does not reach the sibling through --volumes-from either.
_sock_v = "/var/run/docker.sock:/var/run/docker.sock"
_sock_cover = "type=bind,source=/dev/null,target=/var/run/docker.sock"
for _mode, _kw in (
        ("SOURCE", {"source_root": server.SRC_DIR}),
        ("IMAGE", {"target_image": "alpine:3.20"}),
        ("FIRMWARE", {"upload_file": up_file}),
        ("AIBOM", {"model_id": "openai/clip"}),
        ("ANALYZE", {"upload_file": up_file}),
        ("ROOTFS", {"target_dir": server.SRC_DIR}),
        ("BINARY", {"upload_file": up_file})):
    captured.clear()
    rc = server.run_sibling_scan("ghcr.io/sktelecom/bomlens-deep-cve:latest", _mode, run_out,
                                 lambda ln: None, extra_env={"PROJECT_NAME": "p", "PROJECT_VERSION": "1"},
                                 **_kw)
    assert rc == 0, (_mode, rc)
    _a = captured["args"]
    assert "MODE=%s" % _mode in _a, (_mode, _a)
    # Each mode asks for the run folder (writable) and only its own input: a
    # file's folder or a scanned folder read-only, a source tree in its
    # mount's own mode (the build step changes it and puts it back).
    _want = {"SOURCE": [(run_out, False), (server.SRC_DIR, False)],
             "IMAGE": [(run_out, False)],
             "FIRMWARE": [(run_out, False), (os.path.dirname(up_file), True)],
             "AIBOM": [(run_out, False)],
             "ANALYZE": [(run_out, False), (os.path.dirname(up_file), True)],
             "ROOTFS": [(run_out, False), (server.SRC_DIR, True)],
             "BINARY": [(run_out, False), (os.path.dirname(up_file), True)]}[_mode]
    assert _scan_wanted[-1] == ("selfcid000000", _want), (_mode, _scan_wanted[-1])
    assert "--volumes-from" not in _a, (_mode, _a)
    if _mode in ("SOURCE", "IMAGE"):
        assert _a[_a.index(_sock_v) - 1] == "-v", (_mode, _a)
        assert _sock_cover not in _a, (_mode, _a)
    else:
        assert _sock_v not in _a, (_mode, _a)
        assert not any(a.startswith("/var/run/docker.sock") for a in _a), (_mode, _a)
        assert _a[_a.index(_sock_cover) - 1] == "--mount", (_mode, _a)
        # Before the image: a docker-run flag, not an argument to the entrypoint.
        assert _a.index(_sock_cover) < _a.index("ghcr.io/sktelecom/bomlens-deep-cve:latest"), (_mode, _a)

import tempfile
_arch_dir = os.path.realpath(tempfile.mkdtemp())
_sv_src, _sv_cm = server.SRC_DIR, server._container_mounts
server.SRC_DIR = _arch_dir
server._container_mounts = lambda cid: [("bind", "", "/h/src", _arch_dir, True)]
# An IMAGE target the tools read without the engine (a saved image, a registry
# reference) gets the cover; a plain name (maybe only in the engine) or docker:
# keeps the socket.
open(os.path.join(_arch_dir, "a.tar"), "w").close()
for _ref, _engine in (("alpine:3.20", True), ("docker:alpine:3.20", True), ("myapp", True),
                      ("docker-archive:%s/a.tar" % _arch_dir, False), ("oci-archive:%s/a.tar" % _arch_dir, False),
                      ("oci-dir:%s" % _arch_dir, False), ("registry:alpine:3.20", False)):
    captured.clear()
    rc = server.run_sibling_scan("ghcr.io/sktelecom/bomlens-deep-cve:latest", "IMAGE", run_out,
                                 lambda ln: None, target_image=_ref,
                                 extra_env={"PROJECT_NAME": "p", "PROJECT_VERSION": "1"})
    assert rc == 0, (_ref, rc)
    _a = captured["args"]
    assert ("TARGET_IMAGE=%s" % _ref) in _a, (_ref, _a)
    if _engine:
        assert _a[_a.index(_sock_v) - 1] == "-v" and _sock_cover not in _a, (_ref, _a)
    else:
        assert _sock_v not in _a and _a[_a.index(_sock_cover) - 1] == "--mount", (_ref, _a)
# A saved image: the sibling gets the archive file alone, read-only (never its
# folder); a missing, relative, symlinked or directory archive stops it.
_ar = os.path.join(_arch_dir, "arch.tar")
open(_ar, "w").close()
captured.clear()
rc = server.run_sibling_scan("ghcr.io/sktelecom/bomlens-deep-cve:latest", "IMAGE", run_out,
                             lambda ln: None, target_image="docker-archive:" + _ar,
                             extra_env={"PROJECT_NAME": "p", "PROJECT_VERSION": "1"})
_a = captured["args"]
assert rc == 0 and _scan_wanted[-1] == ("selfcid000000", [(run_out, False)]), (rc, _scan_wanted[-1])
assert any(x == 'type=bind,"source=/h/src/arch.tar","target=%s",readonly' % _ar for x in _a), _a
assert not any(x.startswith('type=bind,"source=/h/src",') for x in _a), _a
os.symlink(_ar, os.path.join(_arch_dir, "link.tar"))
os.mkdir(os.path.join(_arch_dir, "adir"))
for _bad in ("docker-archive:/nonexistent/x.tar", "oci-archive:rel.tar",
             "docker-archive:" + os.path.join(_arch_dir, "link.tar"),
             "oci-archive:" + os.path.join(_arch_dir, "adir"),
             "oci-dir:" + _ar):
    captured.clear(); _l = []
    rc = server.run_sibling_scan("ghcr.io/sktelecom/bomlens-deep-cve:latest", "IMAGE", run_out,
                                 _l.append, target_image=_bad,
                                 extra_env={"PROJECT_NAME": "p", "PROJECT_VERSION": "1"})
    assert rc == -1 and "args" not in captured and any("image archive" in x for x in _l), (_bad, rc, _l)
captured.clear()
rc = server.run_sibling_scan("ghcr.io/sktelecom/bomlens-deep-cve:latest", "IMAGE", run_out,
                             lambda ln: None, target_image="oci-dir:" + os.path.join(_arch_dir, "adir"),
                             extra_env={"PROJECT_NAME": "p", "PROJECT_VERSION": "1"})
assert rc == 0 and _scan_wanted[-1][1][-1] == (os.path.join(_arch_dir, "adir"), True), _scan_wanted[-1]
server.SRC_DIR, server._container_mounts = _sv_src, _sv_cm
os.remove(os.path.join(_arch_dir, "link.tar"))
os.rmdir(os.path.join(_arch_dir, "adir"))
os.remove(_ar)
os.remove(os.path.join(_arch_dir, "a.tar"))
os.rmdir(_arch_dir)
assert server._sibling_needs_engine("SOURCE", None) and not server._sibling_needs_engine("BINARY", "docker:x")

# When the mounts cannot be narrowed, the sibling is not started at all (no
# fallback to the whole folder), with an error in the log.
captured.clear()
server._sibling_scan_mounts = lambda cid, wanted, why=None, **kw: None
_rlog = []
rc = server.run_sibling_scan("ghcr.io/sktelecom/bomlens-firmware:1.5.0", "FIRMWARE", run_out,
                             _rlog.append, upload_file=up_file)
assert rc == -1 and "args" not in captured, (rc, captured)
assert any(ln.startswith("[ERROR] could not limit the firmware container") for ln in _rlog), _rlog
server._sibling_scan_mounts = _fake_scan_mounts

# The extra CA bundle path is forwarded by name; the file itself reaches the
# sibling with this container's other mounts.
captured.clear()
os.environ["BOMLENS_EXTRA_CA_CERTS"] = "/bomlens-ca/extra.pem"
try:
    server.run_sibling_scan(
        "ghcr.io/sktelecom/bomlens-aibom:1.5.0", "AIBOM", run_out,
        lambda ln: None, model_id="openai/clip",
    )
finally:
    del os.environ["BOMLENS_EXTRA_CA_CERTS"]
_ca = captured["args"]
assert any(_ca[i] == "-e" and _ca[i + 1] == "BOMLENS_EXTRA_CA_CERTS" for i in range(len(_ca) - 1)), _ca

# The ROOTFS container-store opt-out and the OS license switch reach the
# sibling by name, when set.
captured.clear()
os.environ["BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES"] = "1"
os.environ["BOMLENS_OS_LICENSES"] = "false"
try:
    server.run_sibling_scan(
        "ghcr.io/sktelecom/bomlens-aibom:1.5.0", "AIBOM", run_out,
        lambda ln: None, model_id="openai/clip",
    )
finally:
    del os.environ["BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES"]
    del os.environ["BOMLENS_OS_LICENSES"]
_st = captured["args"]
for _n in ("BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES", "BOMLENS_OS_LICENSES"):
    assert any(_st[i] == "-e" and _st[i + 1] == _n for i in range(len(_st) - 1)), (_n, _st)
assert not any(a.startswith("BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=") for a in _st), _st

# Cancel support: a valid container_name reaches docker run as a `--name`
# (so a cancelled scan can be stopped); an invalid one is dropped, not smuggled.
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-aibom:1.5.0", "AIBOM", run_out,
    lambda ln: None, model_id="openai/clip", container_name="bomlens-sib-demo_1.0",
)
assert rc == 0 and "--name" in captured["args"], captured.get("args")
assert "bomlens-sib-demo_1.0" in captured["args"], captured["args"]
assert captured["container"] == "bomlens-sib-demo_1.0", captured["container"]
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-aibom:1.5.0", "AIBOM", run_out,
    lambda ln: None, model_id="openai/clip", container_name="evil; rm -rf /",
)
assert rc == 0 and "--name" not in captured["args"], captured["args"]
assert captured["container"] is None, captured["container"]

# A firmware upload is read in place (TARGET_FILE = its container path), with no
# extra bind mount — --volumes-from already exposes it under UPLOAD_DIR.
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-firmware:1.5.0", "FIRMWARE", run_out,
    lambda ln: None, upload_file=up_file,
)
assert rc == 0, rc
assert ("TARGET_FILE=%s" % up_file) in captured["args"], captured["args"]

# Deep CVE matching (maven NVD-CPE via grype) on an uploaded SBOM: ANALYZE runs
# as a sibling in the deep-cve image. The upload is read as ANALYZE_SBOM (not the
# firmware TARGET_FILE), and DEEP_CVE=true is forwarded so scan-security.sh runs
# the grype sidecar. deep_cve capability helpers exist for the frontend gate.
assert "ANALYZE" in server._SIBLING_MODES, server._SIBLING_MODES
assert callable(server.deep_cve_capable) and callable(server.deep_cve_usable)
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "ANALYZE", run_out,
    lambda ln: None, upload_file=up_file,
    extra_env={"DEEP_CVE": "true", "GENERATE_SECURITY": "true"},
)
assert rc == 0, rc
_a = captured["args"]
assert "MODE=ANALYZE" in _a, _a
assert ("ANALYZE_SBOM=%s" % up_file) in _a, _a
assert not any(x.startswith("TARGET_FILE=") for x in _a), _a
assert "YOCTO_FROM_BUILD=true" not in _a, _a
# A document found in a Yocto build directory keeps that mark in the sibling.
_saved_args = list(_a)
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "ANALYZE", run_out,
    lambda ln: None, upload_file=up_file,
    extra_env={"DEEP_CVE": "true", "GENERATE_SECURITY": "true", "YOCTO_FROM_BUILD": "true"},
)
assert rc == 0, rc
assert "YOCTO_FROM_BUILD=true" in captured["args"], captured["args"]
captured["args"] = _saved_args
_a = _saved_args
assert "DEEP_CVE=true" in _a, _a
assert "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0" in _a, _a
# DEEP_CVE is NOT forwarded when off (kept out of the argv entirely).
captured.clear()
server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "ANALYZE", run_out,
    lambda ln: None, upload_file=up_file, extra_env={"GENERATE_SECURITY": "true"},
)
assert not any(x == "DEEP_CVE=true" for x in captured["args"]), captured["args"]
assert not any("/input/" in a for a in captured["args"]), captured["args"]

# Deep CVE matching also runs as a sibling on the base-image scan modes (SOURCE,
# IMAGE, ROOTFS, BINARY) — not just an uploaded SBOM. Each carries exactly the
# one env var that mode needs (mirroring the ANALYZE/upload_file case above),
# plus DEEP_CVE=true, and nothing from another mode's input shape.
for m in ("SOURCE", "IMAGE", "ROOTFS", "BINARY"):
    assert m in server._SIBLING_MODES, server._SIBLING_MODES

src_root = server.SRC_DIR + "/myproject"
target_dir = server.SRC_DIR + "/rootfs"
target_image = "ghcr.io/library/nginx:1.25"

captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "SOURCE", run_out,
    lambda ln: None, source_root=src_root,
    extra_env={"DEEP_CVE": "true", "GENERATE_SECURITY": "true"},
)
assert rc == 0, rc
_a = captured["args"]
assert "MODE=SOURCE" in _a, _a
assert ("SOURCE_ROOT=%s" % src_root) in _a, _a
assert "DEEP_CVE=true" in _a, _a
assert "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0" in _a, _a
# A source scan, which starts its own build container, asks for the
# guard-state folder; the AI model scan at the start of this section did not.
assert _scan_guard[-1] is True and _scan_guard[0] is False, _scan_guard
assert not any(x.startswith("TARGET_FILE=") for x in _a), _a
assert not any(x.startswith("TARGET_DIR=") for x in _a), _a
assert not any(x.startswith("TARGET_IMAGE=") for x in _a), _a
assert not any(x.startswith("ANALYZE_SBOM=") for x in _a), _a
assert not any(x.startswith("DECLARED_COMPONENTS_") for x in _a), _a

# Declared components on the deep CVE sibling. --no-components on a source
# scan is forwarded as the fixed literal; an operator's own
# DECLARED_COMPONENTS_* in this server's environment never is.
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "SOURCE", run_out,
    lambda ln: None, source_root=src_root,
    extra_env={"DEEP_CVE": "true", "DECLARED_COMPONENTS_SKIP": "1"},
)
assert rc == 0 and "DECLARED_COMPONENTS_SKIP=1" in captured["args"], captured["args"]
os.environ["DECLARED_COMPONENTS_SKIP"] = "1"
os.environ["DECLARED_COMPONENTS_FILES"] = "/etc/passwd"
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "SOURCE", run_out,
    lambda ln: None, source_root=src_root, extra_env={"DEEP_CVE": "true"},
)
assert rc == 0, rc
assert not any(x.startswith("DECLARED_COMPONENTS_") for x in captured["args"]), captured["args"]
assert "DECLARED_COMPONENTS_SKIP" not in (captured["env"] or {}), "operator SKIP reached the sibling env"
# A Yocto document with a staged declaration file: its fixed path in the run
# folder and the fixed label are forwarded; the operator's FILES is not.
os.makedirs(run_out, exist_ok=True)
staged = os.path.join(run_out, server.DECLARED_COPY_NAME)
open(staged, "w").write("{}")
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "ANALYZE", run_out,
    lambda ln: None, upload_file=up_file,
    extra_env={"DEEP_CVE": "true", "YOCTO_FROM_BUILD": "true",
               "DECLARED_COMPONENTS_FILES": staged,
               "DECLARED_COMPONENTS_LABELS": "anything the request said"},
)
assert rc == 0, rc
_a = captured["args"]
assert ("DECLARED_COMPONENTS_FILES=%s" % staged) in _a, _a
assert ("DECLARED_COMPONENTS_LABELS=%s" % server.DECLARED_YOCTO_LABEL) in _a, _a
assert not any(x == "DECLARED_COMPONENTS_SKIP=1" for x in _a), _a
# Without a request value the operator's /etc/passwd is not forwarded.
captured.clear()
server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "ANALYZE", run_out,
    lambda ln: None, upload_file=up_file,
    extra_env={"DEEP_CVE": "true", "YOCTO_FROM_BUILD": "true"},
)
assert not any(x.startswith("DECLARED_COMPONENTS_") for x in captured["args"]), captured["args"]
os.remove(staged)
del os.environ["DECLARED_COMPONENTS_SKIP"], os.environ["DECLARED_COMPONENTS_FILES"]

captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "IMAGE", run_out,
    lambda ln: None, target_image=target_image,
    extra_env={"DEEP_CVE": "true", "GENERATE_SECURITY": "true"},
)
assert rc == 0, rc
_a = captured["args"]
assert "MODE=IMAGE" in _a, _a
assert ("TARGET_IMAGE=%s" % target_image) in _a, _a
assert "DEEP_CVE=true" in _a, _a
assert not any(x.startswith("TARGET_FILE=") for x in _a), _a
assert not any(x.startswith("SOURCE_ROOT=") for x in _a), _a
assert not any(x.startswith("TARGET_DIR=") for x in _a), _a

captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "ROOTFS", run_out,
    lambda ln: None, target_dir=target_dir,
    extra_env={"DEEP_CVE": "true", "GENERATE_SECURITY": "true"},
)
assert rc == 0, rc
_a = captured["args"]
assert "MODE=ROOTFS" in _a, _a
assert ("TARGET_DIR=%s" % target_dir) in _a, _a
assert "DEEP_CVE=true" in _a, _a
assert not any(x.startswith("TARGET_FILE=") for x in _a), _a
assert not any(x.startswith("SOURCE_ROOT=") for x in _a), _a
assert not any(x.startswith("TARGET_IMAGE=") for x in _a), _a

captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "BINARY", run_out,
    lambda ln: None, upload_file=up_file,
    extra_env={"DEEP_CVE": "true", "GENERATE_SECURITY": "true"},
)
assert rc == 0, rc
_a = captured["args"]
assert "MODE=BINARY" in _a, _a
assert ("TARGET_FILE=%s" % up_file) in _a, _a
assert "DEEP_CVE=true" in _a, _a
assert not any(x.startswith("ANALYZE_SBOM=") for x in _a), _a

# DEEP_CVE off -> stays out of the argv on every one of these modes too (not
# just ANALYZE).
for m, kw in (("SOURCE", {"source_root": src_root}),
              ("IMAGE", {"target_image": target_image}),
              ("ROOTFS", {"target_dir": target_dir}),
              ("BINARY", {"upload_file": up_file})):
    captured.clear()
    rc = server.run_sibling_scan(
        "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", m, run_out,
        lambda ln: None, extra_env={"GENERATE_SECURITY": "true"}, **kw,
    )
    assert rc == 0, (m, rc)
    assert not any(x == "DEEP_CVE=true" for x in captured["args"]), (m, captured["args"])

# FIRMWARE/AIBOM never carry DEEP_CVE even if a caller sets it — those two use
# their own tools and never swap to the deep-cve image.
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-firmware:1.5.0", "FIRMWARE", run_out,
    lambda ln: None, upload_file=up_file, extra_env={"DEEP_CVE": "true"},
)
assert rc == 0, rc
assert not any(x == "DEEP_CVE=true" for x in captured["args"]), captured["args"]
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-aibom:1.5.0", "AIBOM", run_out,
    lambda ln: None, model_id="openai/clip", extra_env={"DEEP_CVE": "true"},
)
assert rc == 0, rc
assert not any(x == "DEEP_CVE=true" for x in captured["args"]), captured["args"]

# A SOURCE scan also forwards SOURCE_ROOT_HOST unchanged when present, so the
# deep-cve sibling's own entrypoint sees the same "this tree is under a mount
# we own" signal an in-process SOURCE scan gets (its VALUE is unused there —
# see server.py — only non-emptiness matters); absent, nothing is forwarded.
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "SOURCE", run_out,
    lambda ln: None, source_root=src_root,
    extra_env={"DEEP_CVE": "true", "SOURCE_ROOT_HOST": "/Users/x/project"},
)
assert rc == 0, rc
assert "SOURCE_ROOT_HOST=/Users/x/project" in captured["args"], captured["args"]
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "SOURCE", run_out,
    lambda ln: None, source_root=src_root, extra_env={"DEEP_CVE": "true"},
)
assert rc == 0, rc
assert not any(x.startswith("SOURCE_ROOT_HOST=") for x in captured["args"]), captured["args"]

# Deep license with deep CVE: the licence scan this server ran first is
# handed to the deep-cve sibling as its exit code and start time, re-formatted;
# a malformed value is not forwarded.
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "SOURCE", run_out,
    lambda ln: None, source_root=src_root,
    extra_env={"DEEP_CVE": "true", "DEEP_LICENSE": "true", "BOMLENS_DEEP_LICENSE_RC": "6",
               "BOMLENS_DEEP_LICENSE_STARTED": "2026-01-02T03:04:05Z"},
)
assert rc == 0, rc
assert "BOMLENS_DEEP_LICENSE_RC=6" in captured["args"], captured["args"]
assert "BOMLENS_DEEP_LICENSE_STARTED=2026-01-02T03:04:05Z" in captured["args"], captured["args"]
captured.clear()
server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "SOURCE", run_out,
    lambda ln: None, source_root=src_root,
    extra_env={"DEEP_CVE": "true", "BOMLENS_DEEP_LICENSE_RC": "0; rm -rf /",
               "BOMLENS_DEEP_LICENSE_STARTED": "now"},
)
assert not any(x.startswith("BOMLENS_DEEP_LICENSE_") for x in captured["args"]), captured["args"]
# run_deep_license_first runs deep-license.sh here (scancode stubbed) and
# leaves the exit code and start time in env for the sibling.
import tempfile as _tf, os as _os, re
_dl_src = _tf.mkdtemp(); _dl_out = _tf.mkdtemp(); _dl_bin = _tf.mkdtemp()
open(_os.path.join(_dl_src, "LICENSE"), "w").write("MIT License\n")
_stub = _os.path.join(_dl_bin, "scancode")
open(_stub, "w").write('#!/bin/bash\nout=""\nwhile [ $# -gt 0 ]; do case "$1" in --json-pp) out="$2"; shift 2 ;; *) shift ;; esac; done\necho \'{"files":[]}\' > "$out"\n')
_os.chmod(_stub, 0o755)
_dl_env = {"PATH": _os.environ.get("PATH", ""), "BOMLENS_SCANCODE": _stub}
_dl_rc = server.run_deep_license_first(_dl_src, _dl_out, "My App", "1.0", _dl_env, lambda ln: None)
assert _dl_rc == 0 and _dl_env["BOMLENS_DEEP_LICENSE_RC"] == "0", (_dl_rc, _dl_env)
assert _os.path.isfile(_os.path.join(_dl_out, "My_App_1.0_scancode.json"))
assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", _dl_env["BOMLENS_DEEP_LICENSE_STARTED"])
assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", _dl_env["BOMLENS_DEEP_LICENSE_ENDED"])
captured.clear()
server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "SOURCE", run_out,
    lambda ln: None, source_root=src_root,
    extra_env={"DEEP_CVE": "true", "DEEP_LICENSE": "true", "BOMLENS_DEEP_LICENSE_RC": "0",
               "BOMLENS_DEEP_LICENSE_STARTED": "2026-01-02T03:04:05Z",
               "BOMLENS_DEEP_LICENSE_ENDED": "2026-01-02T03:09:05Z"},
)
assert "BOMLENS_DEEP_LICENSE_ENDED=2026-01-02T03:09:05Z" in captured["args"], captured["args"]
# Cancel during the licence scan: scancode prints nothing, so the cancel is
# polled, not read per line. The whole process group is ended (the stub's own
# child included) within the grace period, and no exit code is handed on.
import time as _time, signal as _signal
_slow = _os.path.join(_dl_bin, "scancode-slow")
_kid = _os.path.join(_dl_bin, "kid.pid")
open(_slow, "w").write('#!/bin/bash\ntrap "" TERM\nsleep 60 &\necho $! > "%s"\nwait\n' % _kid)
_os.chmod(_slow, 0o755)
_saved_grace = server.CANCEL_GRACE_SECONDS
server.CANCEL_GRACE_SECONDS = 2
_c_env = {"PATH": _os.environ.get("PATH", ""), "BOMLENS_SCANCODE": _slow}
_t0 = _time.monotonic()
_beats = []
_c_rc = server.run_deep_license_first(_dl_src, _dl_out, "My App", "1.0", _c_env, lambda ln: None,
                                      cancel=lambda: _time.monotonic() - _t0 > 1.5,
                                      heartbeat=lambda: _beats.append(1))
_elapsed = _time.monotonic() - _t0
server.CANCEL_GRACE_SECONDS = _saved_grace
assert _c_rc is None and "BOMLENS_DEEP_LICENSE_RC" not in _c_env, (_c_rc, _c_env)
assert _elapsed < 10, _elapsed
_kpid = int(open(_kid).read().strip())
_gone = False
for _i in range(20):
    try:
        _os.kill(_kpid, 0)
    except ProcessLookupError:
        _gone = True
        break
    _time.sleep(0.1)
assert _gone, "the licence scan's child process is still running"
assert not _os.path.exists(_os.path.join(_dl_out, "My_App_1.0_scancode.json"))

# Vendored-OSS identification (SCANOSS) can ride the same SOURCE sibling: the
# flag is forwarded verbatim, and a credential goes by NAME ONLY, never as its
# value, mirroring API_KEY/HF_TOKEN.
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "SOURCE", run_out,
    lambda ln: None, source_root=src_root,
    extra_env={"DEEP_CVE": "true", "IDENTIFY_VENDORED": "true",
               "SCANOSS_API_KEY": "scanoss-secret-should-not-appear"},
)
assert rc == 0, rc
_a = captured["args"]
assert "IDENTIFY_VENDORED=true" in _a, _a
assert "SCANOSS_API_KEY" in _a and not any(x.startswith("SCANOSS_API_KEY=") for x in _a), _a
assert "scanoss-secret-should-not-appear" not in " ".join(_a), "SCANOSS key leaked onto the argv"
assert (captured["env"] or {}).get("SCANOSS_API_KEY") == "scanoss-secret-should-not-appear"
# IMAGE never carries the vendored-OSS flags (source-only).
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "IMAGE", run_out,
    lambda ln: None, target_image=target_image,
    extra_env={"DEEP_CVE": "true", "IDENTIFY_VENDORED": "true",
               "SCANOSS_API_KEY": "scanoss-secret-should-not-appear"},
)
assert rc == 0, rc
assert not any(x.startswith("IDENTIFY_VENDORED") for x in captured["args"]), captured["args"]
assert not any(x.startswith("SCANOSS_API_KEY") for x in captured["args"]), captured["args"]
# The local match engine (see match_engine_apply): the sibling joins the engine's network, gets the
# engine's address and no key, and mounts the line index only when one is given.
captured.clear()
os.environ["SCANOSS_API_URL"] = "https://operator.example/api"
_le = {"DEEP_CVE": "true", "IDENTIFY_VENDORED": "true", "SCANOSS_API_KEY": "scanoss-secret-should-not-appear"}
_doc = {"state": "local", "address": "http://bomlens-match-engine-1-2-3:5443/scan/direct", "network": "bomlens-match-1-2-3",
        "edition": "file", "version": "2027.01", "indexVolume": "bomlens-match-index-2027.01", "runId": "1767000000-123-456",
        "uiId": "0123456789ab", "messages": []}
_lines, _rec = server.match_engine_apply(_le, _doc, True)
assert _rec == {"source": "local", "edition": "file", "version": "2027.01"}, _rec
rc = server.run_sibling_scan("ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "SOURCE", run_out, lambda ln: None,
                             source_root=src_root, extra_env=_le)
assert rc == 0, rc
_a = captured["args"]
assert _a[_a.index("--network") + 1] == "bomlens-match-1-2-3", _a
assert "SCANOSS_API_URL=http://bomlens-match-engine-1-2-3:5443/scan/direct" in _a and "BOMLENS_MATCH_SOURCE=local" in _a, _a
assert "SCANOSS_API_URL" not in _a, "the operator's address was forwarded by name next to the engine's"
assert "SCANOSS_API_KEY" not in _a and "scanoss-secret-should-not-appear" not in " ".join(_a), _a
assert "bomlens-match-index-2027.01:/vendored-in/match-index:ro" in _a, _a
assert "SCANOSS_VERSION_INDEX=/vendored-in/match-index/versions.sqlite3" in _a, _a
assert "SCANOSS_API_KEY" not in (captured["env"] or {}), "the key rides the sibling's environment"
assert "BOMLENS_MATCH_UNAVAILABLE=1" not in _a
# An index the operator gave wins: the sibling is given no mount of ours.
captured.clear()
os.environ["SCANOSS_VERSION_INDEX"] = "/vendored-in/operator.sqlite3"
_le = {"DEEP_CVE": "true", "IDENTIFY_VENDORED": "true"}
server.match_engine_apply(_le, _doc, True)
assert "BOMLENS_MATCH_INDEX_VOLUME" not in _le, _le
rc = server.run_sibling_scan("ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "SOURCE", run_out, lambda ln: None,
                             source_root=src_root, extra_env=_le)
assert not any("match-index" in x for x in captured["args"]) and "SCANOSS_VERSION_INDEX" in captured["args"], captured["args"]
del os.environ["SCANOSS_VERSION_INDEX"]
# An engine that is not available: an address nothing answers, the marker, no network, no key.
captured.clear()
_le = {"DEEP_CVE": "true", "IDENTIFY_VENDORED": "true", "SCANOSS_API_KEY": "scanoss-secret-should-not-appear"}
_lines, _rec = server.match_engine_apply(_le, {"state": "unavailable", "why": "no engine", "messages": ["[vendored] WARN: x"]}, True)
assert _rec["source"] == "unavailable" and _lines == ["[vendored] WARN: x"], (_rec, _lines)
rc = server.run_sibling_scan("ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "SOURCE", run_out, lambda ln: None,
                             source_root=src_root, extra_env=_le)
_a = captured["args"]
assert "BOMLENS_MATCH_UNAVAILABLE=1" in _a and "BOMLENS_MATCH_SOURCE=local" in _a and "--network" not in _a, _a
assert any(x.startswith("SCANOSS_API_URL=http://") for x in _a) and "SCANOSS_API_KEY" not in _a, _a
# A state that is not local or unavailable changes nothing in the scan's environment.
for _st in ("none", "unsupported", "off"):
    _e = {"IDENTIFY_VENDORED": "true", "SCANOSS_API_KEY": "k"}
    server.match_engine_apply(_e, {"state": _st, "messages": []}, False)
    assert _e == {"IDENTIFY_VENDORED": "true", "SCANOSS_API_KEY": "k"}, (_st, _e)
# In the scan's own container the line index cannot be mounted: the scan asks a short container (the
# volume, the run and container ids label it), no network is joined and no notice says the index is unused.
_e = {}
_lines, _ = server.match_engine_apply(_e, _doc, False)
assert "BOMLENS_MATCH_NETWORK" not in _e, _e
assert _e["BOMLENS_MATCH_INDEX_VOLUME"] == "bomlens-match-index-2027.01" and _e["BOMLENS_MATCH_RUN_ID"] == "1767000000-123-456" \
    and _e["BOMLENS_MATCH_UI_ID"] == "0123456789ab" and _e["BOMLENS_MATCH_LOOKUP_IMAGE"], _e
assert not any("not used" in x for x in _lines), _lines
# Without the helper's run id the lookup cannot be labelled: no volume is given and the log says so once.
_e = {}
_lines, _ = server.match_engine_apply(_e, {k: v for k, v in _doc.items() if k != "runId"}, False)
assert "BOMLENS_MATCH_INDEX_VOLUME" not in _e and sum("line index could not be used" in x for x in _lines) == 1, (_e, _lines)
# A volume or run id that is not a plain name is never passed on.
for _bad in ({"indexVolume": "x --privileged"}, {"indexVolume": "-v/:/x"}, {"runId": "1 2"}):
    _e = {}
    server.match_engine_apply(_e, dict(_doc, **_bad), False)
    assert "BOMLENS_MATCH_INDEX_VOLUME" not in _e and not any(k.startswith("BOMLENS_MATCH_RUN") for k in _e), (_bad, _e)
# An index file given by the user wins.
os.environ["SCANOSS_VERSION_INDEX"] = "/x/y.sqlite3"
_e = {}
server.match_engine_apply(_e, _doc, False)
del os.environ["SCANOSS_VERSION_INDEX"]
assert "BOMLENS_MATCH_INDEX_VOLUME" not in _e, _e
# The file edition drops partial matches.
_e = {"SCANOSS_SNIPPETS": "true", "BOMLENS_KEEP_MATCHES": "true"}
server.match_engine_apply(_e, dict(_doc, dropSnippets=True), False)
assert _e["SCANOSS_SNIPPETS"] == "false" and _e["BOMLENS_KEEP_MATCHES"] == "false", _e
# An address that is not the engine's own form is never used.
_e = {}
_, _rec = server.match_engine_apply(_e, dict(_doc, address="http://evil.example/x"), False)
assert _rec["source"] == "unavailable" and _e["SCANOSS_API_URL"] == "http://match-engine:5443/scan/direct", (_rec, _e)
# A blank key or address is no setting: neither is forwarded by name.
captured.clear()
os.environ["SCANOSS_API_URL"] = "   "
_e = {"DEEP_CVE": "true", "IDENTIFY_VENDORED": "true", "SCANOSS_API_KEY": "  "}
rc = server.run_sibling_scan("ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "SOURCE", run_out, lambda ln: None, source_root=src_root, extra_env=_e)
assert "SCANOSS_API_KEY" not in captured["args"] and "SCANOSS_API_URL" not in captured["args"], captured["args"]
del os.environ["SCANOSS_API_URL"]
# Hub lookup of the referenced models: source scans only, token by NAME ONLY.
captured.clear()
os.environ["HF_TOKEN"] = "hf-secret-should-not-appear"
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "SOURCE", run_out,
    lambda ln: None, source_root=src_root,
    extra_env={"DEEP_CVE": "true", "MODEL_RESOLVE": "true"},
)
assert rc == 0, rc
_a = captured["args"]
assert "MODEL_RESOLVE=true" in _a and "HF_TOKEN" in _a, _a
assert "hf-secret-should-not-appear" not in " ".join(_a), "HF token leaked onto the argv"
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "IMAGE", run_out,
    lambda ln: None, target_image=target_image,
    extra_env={"DEEP_CVE": "true", "MODEL_RESOLVE": "true"},
)
assert rc == 0, rc
assert not any(x.startswith("MODEL_RESOLVE") for x in captured["args"]), captured["args"]
assert "HF_TOKEN" not in captured["args"], captured["args"]
del os.environ["HF_TOKEN"]

# Path-safety regression: SOURCE_ROOT / TARGET_DIR outside every allowed scan
# root (SRC_DIR, UPLOAD_DIR, ALLOWED_SCAN_ROOTS) is refused before any docker
# run is attempted, exactly like the existing upload_file / out_dir guards.
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "SOURCE", run_out,
    lambda ln: None, source_root="/etc",
)
assert rc == -1 and "args" not in captured, (rc, captured)
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "SOURCE", run_out,
    lambda ln: None, source_root="/etc/../etc/passwd",
)
assert rc == -1 and "args" not in captured, (rc, captured)
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "ROOTFS", run_out,
    lambda ln: None, target_dir="/etc",
)
assert rc == -1 and "args" not in captured, (rc, captured)
# An invalid image reference (leading '-', flag smuggling) is refused too.
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "IMAGE", run_out,
    lambda ln: None, target_image="-v/etc:/etc",
)
assert rc == -1 and "args" not in captured, (rc, captured)

# The retired firmware OSV option: the cve-bin-tool control vars are never
# forwarded to a sibling, on the firmware path or any other, even if present
# in extra_env.
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-firmware:1.5.0", "FIRMWARE", run_out,
    lambda ln: None, upload_file=up_file,
    extra_env={"CVE_BIN_TOOL_DISABLE_SOURCES": "GAD", "CVE_BIN_TOOL_MODE": "online"},
)
assert rc == 0, rc
assert not any(a.startswith("CVE_BIN_TOOL_") for a in captured["args"]), captured["args"]

captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-aibom:1.5.0", "AIBOM", run_out,
    lambda ln: None, model_id="openai/clip",
    extra_env={"CVE_BIN_TOOL_DISABLE_SOURCES": "GAD", "CVE_BIN_TOOL_MODE": "online"},
)
assert rc == 0, rc
assert not any(a.startswith("CVE_BIN_TOOL_") for a in captured["args"]), captured["args"]

# AI usage scenario (usage= -> AI_USAGE_CONTEXT): forwarded to the AIBOM sibling
# only as one of the fixed allowlist literals; an out-of-allowlist value is
# dropped (never smuggled into the argv), and FIRMWARE never carries it (the
# AI modes, ANALYZE and SOURCE do, tested with the isolated scans below).
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-aibom:1.5.0", "AIBOM", run_out,
    lambda ln: None, model_id="openai/clip",
    extra_env={"AI_USAGE_CONTEXT": "redistribute"},
)
assert rc == 0, rc
assert "AI_USAGE_CONTEXT=redistribute" in captured["args"], captured["args"]
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-aibom:1.5.0", "AIBOM", run_out,
    lambda ln: None, model_id="openai/clip",
    extra_env={"AI_USAGE_CONTEXT": "commercial; rm -rf /"},
)
assert rc == 0, rc
assert not any(a.startswith("AI_USAGE_CONTEXT") for a in captured["args"]), captured["args"]
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-firmware:1.5.0", "FIRMWARE", run_out,
    lambda ln: None, upload_file=up_file,
    extra_env={"AI_USAGE_CONTEXT": "redistribute"},
)
assert rc == 0, rc
assert not any(a.startswith("AI_USAGE_CONTEXT") for a in captured["args"]), captured["args"]

# The dataset-source walk limits are operator environment variables: forwarded
# to the AIBOM sibling only as whole numbers, never as raw text.
_saved_ds = {k: os.environ.get(k) for k in ("AIBOM_DATASET_DEPTH", "AIBOM_DATASET_MAX_LOOKUPS")}
os.environ["AIBOM_DATASET_DEPTH"] = "0"
os.environ["AIBOM_DATASET_MAX_LOOKUPS"] = "5; rm -rf /"
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-aibom:1.5.0", "AIBOM", run_out,
    lambda ln: None, model_id="openai/clip",
)
assert rc == 0, rc
assert "AIBOM_DATASET_DEPTH=0" in captured["args"], captured["args"]
assert not any(a.startswith("AIBOM_DATASET_MAX_LOOKUPS") for a in captured["args"]), captured["args"]
for _k, _v in _saved_ds.items():
    if _v is None:
        os.environ.pop(_k, None)
    else:
        os.environ[_k] = _v

# CONFORMANCE_PROFILE reaches the deep-cve sibling ANALYZE runs on when the base
# image lacks grype: a missed forward would silently re-grade a submission
# under review against the wrong thresholds. Forwarded only as one of the two
# recognized values, same allowlist rule as AI_USAGE_CONTEXT above.
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "ANALYZE", run_out,
    lambda ln: None, upload_file=up_file,
    extra_env={"CONFORMANCE_PROFILE": "skt-submission"},
)
assert rc == 0, rc
assert "CONFORMANCE_PROFILE=skt-submission" in captured["args"], captured["args"]
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "ANALYZE", run_out,
    lambda ln: None, upload_file=up_file,
    extra_env={"CONFORMANCE_PROFILE": "bogus; rm -rf /"},
)
assert rc == 0, rc
assert not any(a.startswith("CONFORMANCE_PROFILE") for a in captured["args"]), captured["args"]

# CYCLONEDX_SPEC_VERSION (the form's CycloneDX version) reaches a sibling the
# same way: only as 1.6 or 1.7, and nothing at all for any other value.
for _sv in ("1.6", "1.7"):
    captured.clear()
    rc = server.run_sibling_scan(
        "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "ANALYZE", run_out,
        lambda ln: None, upload_file=up_file,
        extra_env={"CYCLONEDX_SPEC_VERSION": _sv},
    )
    assert rc == 0, rc
    assert "CYCLONEDX_SPEC_VERSION=%s" % _sv in captured["args"], captured["args"]
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "ANALYZE", run_out,
    lambda ln: None, upload_file=up_file,
    extra_env={"CYCLONEDX_SPEC_VERSION": "1.7; rm -rf /"},
)
assert rc == 0, rc
assert not any(a.startswith("CYCLONEDX_SPEC_VERSION") for a in captured["args"]), captured["args"]

# PURL/LICENSE/HASH/FIELD_MIN_PCT: an operator's environment variable on this
# server's own container (docs/reference/docker-image.md), not a request field
# -- so _pct_env reads os.environ directly, and the test sets it there too
# (not via extra_env, which run_sibling_scan merges in as if it were a request
# field). A missed forward would silently re-grade a scan against the default
# thresholds instead of the operator's own, the same class of bug as
# CONFORMANCE_PROFILE above.
_PCT_VARS = ("PURL_MIN_PCT", "LICENSE_MIN_PCT", "HASH_MIN_PCT", "FIELD_MIN_PCT")
for _v in _PCT_VARS:
    os.environ[_v] = "77"
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "ANALYZE", run_out,
    lambda ln: None, upload_file=up_file,
)
assert rc == 0, rc
for _v in _PCT_VARS:
    assert ("%s=77" % _v) in captured["args"], (_v, captured["args"])
for _v in _PCT_VARS:
    del os.environ[_v]

# Unset -> not forwarded at all (validate-sbom.sh's own default applies).
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "ANALYZE", run_out,
    lambda ln: None, upload_file=up_file,
)
assert rc == 0, rc
assert not any(a.startswith(_PCT_VARS) for a in captured["args"]), captured["args"]

# A bad value (non-numeric, or numeric but out of 0-100) is dropped, not
# forwarded as-is -- validate-sbom.sh's `--argjson` would crash the whole
# conformance step on the non-numeric one.
for _bad in ("abc", "150", "-5", "12.5", ""):
    os.environ["PURL_MIN_PCT"] = _bad
    captured.clear()
    rc = server.run_sibling_scan(
        "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "ANALYZE", run_out,
        lambda ln: None, upload_file=up_file,
    )
    assert rc == 0, rc
    assert not any(a.startswith("PURL_MIN_PCT") for a in captured["args"]), (_bad, captured["args"])
    del os.environ["PURL_MIN_PCT"]

# DEEP_LICENSE and BYTE_STABLE: plain New scan checkboxes the request already
# sets on the in-process env dict (server's own env.update above), not an
# operator environment variable like the four PCT vars -- so the test drives
# them via extra_env, the same way CONFORMANCE_PROFILE above does. A missed
# forward would silently drop a checkbox the reader just turned on.
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "SOURCE", run_out,
    lambda ln: None, source_root=src_root,
    extra_env={"DEEP_LICENSE": "true", "BYTE_STABLE": "true"},
)
assert rc == 0, rc
assert "DEEP_LICENSE=true" in captured["args"], captured["args"]
assert "BYTE_STABLE=true" in captured["args"], captured["args"]

# Off (or simply not set) forwards the explicit "false", not silence -- a
# missing key must not fall back to _bool_env's default-true.
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "SOURCE", run_out,
    lambda ln: None, source_root=src_root,
)
assert rc == 0, rc
assert "DEEP_LICENSE=false" in captured["args"], captured["args"]
assert "BYTE_STABLE=false" in captured["args"], captured["args"]

# ANALYZE_CPE_INDEX: the Analyze form's opt-in toggle, read like DEEP_LICENSE.
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "ANALYZE", run_out,
    lambda ln: None, upload_file=up_file,
    extra_env={"ANALYZE_CPE_INDEX": "true"},
)
assert rc == 0, rc
assert "ANALYZE_CPE_INDEX=true" in captured["args"], captured["args"]
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "ANALYZE", run_out,
    lambda ln: None, upload_file=up_file,
)
assert rc == 0, rc
assert "ANALYZE_CPE_INDEX=false" in captured["args"], captured["args"]

# SECURITY_ENRICH/ENRICH_MALICIOUS: an operator's own container environment
# (docs/reference/cli.md, docs/reference/docker-image.md), not a request
# field -- same as the PCT vars, forwarded via extra_env the way
# run_sibling_scan's caller passes its own os.environ.copy()-based env
# through. Both default on and must reach the sibling explicitly off when the
# operator turned them off (e.g. air-gapped, no EPSS/KEV/malicious lookup);
# a missed forward would silently re-enable them only in the sibling.
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "SOURCE", run_out,
    lambda ln: None, source_root=src_root,
    extra_env={"SECURITY_ENRICH": "false", "ENRICH_MALICIOUS": "false"},
)
assert rc == 0, rc
assert "SECURITY_ENRICH=false" in captured["args"], captured["args"]
assert "ENRICH_MALICIOUS=false" in captured["args"], captured["args"]

# Unset (or any other value) forwards the explicit default "true" -- the
# missing-key case _bool_env is meant for, unlike DEEP_LICENSE/BYTE_STABLE.
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "SOURCE", run_out,
    lambda ln: None, source_root=src_root,
)
assert rc == 0, rc
assert "SECURITY_ENRICH=true" in captured["args"], captured["args"]
assert "ENRICH_MALICIOUS=true" in captured["args"], captured["args"]

# STALENESS_ENRICH: same operator-environment story, but opt-in (default off)
# like DEEP_LICENSE/BYTE_STABLE -- on must be explicit, and unset must forward
# the explicit "false", not silence.
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "SOURCE", run_out,
    lambda ln: None, source_root=src_root,
    extra_env={"STALENESS_ENRICH": "true"},
)
assert rc == 0, rc
assert "STALENESS_ENRICH=true" in captured["args"], captured["args"]
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "SOURCE", run_out,
    lambda ln: None, source_root=src_root,
)
assert rc == 0, rc
assert "STALENESS_ENRICH=false" in captured["args"], captured["args"]

# REACHABILITY: the scan form's Go reachability toggle, opt-in like
# DEEP_LICENSE -- on must be explicit, unset forwards the explicit "false".
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "SOURCE", run_out,
    lambda ln: None, source_root=src_root,
    extra_env={"REACHABILITY": "true"},
)
assert rc == 0, rc
assert "REACHABILITY=true" in captured["args"], captured["args"]
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "SOURCE", run_out,
    lambda ln: None, source_root=src_root,
)
assert rc == 0, rc
assert "REACHABILITY=false" in captured["args"], captured["args"]

# SECURITY_NVD_VERIFY + NVD_API_KEY: opt-in, meaningful only alongside
# DEEP_CVE (gated the same way scan-security.sh gates scan-nvd-cpe.py). The
# key is a secret, forwarded by NAME ONLY like SCANOSS_API_KEY above -- never
# inlined as NVD_API_KEY=value.
NVD_SENTINEL = "nvd_sentinel_do_not_leak_7c2e"
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "SOURCE", run_out,
    lambda ln: None, source_root=src_root,
    extra_env={"DEEP_CVE": "true", "SECURITY_NVD_VERIFY": "true", "NVD_API_KEY": NVD_SENTINEL},
)
assert rc == 0, rc
_a = captured["args"]
assert "SECURITY_NVD_VERIFY=true" in _a, _a
assert "NVD_API_KEY" in _a and not any(x.startswith("NVD_API_KEY=") for x in _a), _a
assert not any(NVD_SENTINEL in a for a in _a), "NVD_API_KEY value leaked into argv"
assert (captured["env"] or {}).get("NVD_API_KEY") == NVD_SENTINEL, "subprocess env must carry the key for name-only -e"

# SECURITY_NVD_VERIFY without DEEP_CVE -> not forwarded (the version filter it
# controls never runs outside a deep-cve scan).
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "SOURCE", run_out,
    lambda ln: None, source_root=src_root,
    extra_env={"SECURITY_NVD_VERIFY": "true", "NVD_API_KEY": NVD_SENTINEL},
)
assert rc == 0, rc
assert not any(x.startswith("SECURITY_NVD_VERIFY") for x in captured["args"]), captured["args"]
assert not any(x == "NVD_API_KEY" for x in captured["args"]), captured["args"]

# SECURITY_NVD_VERIFY off (default) with DEEP_CVE on -> stays out of the argv,
# and no key is forwarded without it.
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "SOURCE", run_out,
    lambda ln: None, source_root=src_root,
    extra_env={"DEEP_CVE": "true", "NVD_API_KEY": NVD_SENTINEL},
)
assert rc == 0, rc
assert not any(x.startswith("SECURITY_NVD_VERIFY") for x in captured["args"]), captured["args"]
assert not any(x == "NVD_API_KEY" for x in captured["args"]), captured["args"]

# HF_TOKEN: inherited from THIS container's environment (never posted to the UI)
# and forwarded by name only, so the secret stays out of the docker-run argv.
HF_SENTINEL = "hf_sentinel_do_not_leak_9f3a"
os.environ["HF_TOKEN"] = HF_SENTINEL
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-aibom:1.5.0", "AIBOM", run_out,
    lambda ln: None, model_id="openai/clip",
)
assert rc == 0, rc
assert "HF_TOKEN" in captured["args"], captured["args"]
assert captured["args"][captured["args"].index("HF_TOKEN") - 1] == "-e", captured["args"]
# The value itself must appear nowhere in argv (bare -e, not -e NAME=VALUE).
assert not any(HF_SENTINEL in a for a in captured["args"]), "HF_TOKEN value leaked into argv"

# Firmware never carries it: only the AI-model path talks to HuggingFace.
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-firmware:1.5.0", "FIRMWARE", run_out,
    lambda ln: None, upload_file=up_file,
)
assert rc == 0, rc
assert "HF_TOKEN" not in captured["args"], captured["args"]

# No token in the environment -> no flag at all (anonymous, public models only).
del os.environ["HF_TOKEN"]
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-aibom:1.5.0", "AIBOM", run_out,
    lambda ln: None, model_id="openai/clip",
)
assert rc == 0, rc
assert "HF_TOKEN" not in captured["args"], captured["args"]

# A bogus mode is refused before any docker run is attempted.
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-aibom:1.5.0", "EVIL", run_out, lambda ln: None,
)
assert rc == -1 and "args" not in captured, (rc, captured)

# A bogus model id is refused too.
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-aibom:1.5.0", "AIBOM", run_out,
    lambda ln: None, model_id="--privileged",
)
assert rc == -1 and "args" not in captured, (rc, captured)

# An output dir outside OUTPUT_DIR (traversal / absolute escape) is refused.
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-aibom:1.5.0", "AIBOM", "/etc",
    lambda ln: None, model_id="openai/clip",
)
assert rc == -1 and "args" not in captured, (rc, captured)

# A firmware upload outside UPLOAD_DIR is refused too.
captured.clear()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-firmware:1.5.0", "FIRMWARE", run_out,
    lambda ln: None, upload_file="/etc/passwd",
)
assert rc == -1 and "args" not in captured, (rc, captured)

# Deep-cve NVD-verification progress markers become an on_deepcve_progress
# call (clamped 0..100); a missing handler falls back to log. The retired
# firmware CVE-DB marker is no longer parsed and stays a plain log line.
logs = []; deep_progs = []
server._emit_or_log("[deep-cve-progress] 7%", logs.append, deep_progs.append)
server._emit_or_log("[deep-cve-progress] 150%", logs.append, deep_progs.append)
server._emit_or_log("[firmware-cvedb-progress] 5%", logs.append, deep_progs.append)
server._emit_or_log("regular build line", logs.append, deep_progs.append)
server._emit_or_log("[deep-cve-progress] 20%", logs.append, None)
assert deep_progs == [7, 100], deep_progs
assert logs == ["[firmware-cvedb-progress] 5%", "regular build line", "[deep-cve-progress] 20%"], logs
PY
then
    pass "sibling dispatch allowlists image/mode/model-id and sanitizes env (no flag/shell injection)"
else
    fail "sibling dispatch guard failed (see assertion above)"
fi

echo "== scans of handed-in input run in a sibling without the socket (isolated_scan_sibling) =="
# While the web UI container holds the engine socket, the root file system,
# binary, received SBOM, firmware, AI model and model file scans run in a
# sibling: from this container's own image (never pulled, works offline) unless
# the mode needs the firmware or AIBOM image, with /dev/null over the socket
# path and Trivy's database kept in one place across siblings.
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" "$WORK" > "$WORK/isolated-routing.out" <<'PY'
import json, os, stat, sys, tempfile
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
work = sys.argv[2]
real_mounted_here, real_trivy_db_mounted = server._mounted_here, server._trivy_db_mounted
real_container_mounts = server._container_mounts

# engine_socket_held: an engine to reach (the socket, or DOCKER_HOST with any
# scheme) and a container. The docker CLI is the caller's check (it stops the
# scan without it). SBOM_CONTAINER_MARKERS, set for this whole file, replaces
# the /proc reading, so a host and a CI container answer the same.
assert server._CONTAINER_MARKERS_SET and not server.in_container()
marker = os.path.join(work, "iso-marker")
open(marker, "w").close()
real_docker_capable = server.docker_capable
server.docker_capable = lambda: True
server._CONTAINER_MARKERS = (marker,)
assert server.in_container() and server.engine_socket_held()
server._CONTAINER_MARKERS = (os.path.join(work, "no-such-marker"),)
assert not server.engine_socket_held(), "outside a container the scan stays in process"
server._CONTAINER_MARKERS = (marker,)
server.docker_capable = lambda: False
os.environ.pop("DOCKER_HOST", None)
assert not server.engine_socket_held()
for host in ("tcp://10.0.0.5:2375", "ssh://u@h", "unix:///run/podman/podman.sock", "npipe:////./pipe/x"):
    os.environ["DOCKER_HOST"] = host
    assert server.engine_reachable() and server.engine_socket_held(), host
os.environ["DOCKER_HOST"] = "  "
assert not server.engine_reachable()
os.environ.pop("DOCKER_HOST")
server.docker_capable = real_docker_capable

# _own_image_ref reads .Image of this container: Docker's sha256:<hex> and
# Podman's bare hex are taken; anything else, or a failing inspect, is None.
fake = tempfile.mkdtemp(dir=work)
with open(os.path.join(fake, "docker"), "w") as fh:
    fh.write('#!/bin/sh\necho "$*" >> "%s/calls"\nprintf "%%s\\n" "$FAKE_IMAGE_OUT"\nexit "${FAKE_IMAGE_RC:-0}"\n' % fake)
os.chmod(os.path.join(fake, "docker"), 0o755)
os.environ["PATH"] = fake + os.pathsep + os.environ["PATH"]
server._self_container_id = lambda: "selfcid000000"
hexid = "ab" * 32
for out, rc, want in (("sha256:" + hexid, "0", "sha256:" + hexid), (hexid, "0", hexid),
                      ("sha256:" + hexid, "1", None), ("--privileged", "0", None),
                      ("sha256:%s x" % hexid, "0", None)):
    del server._own_image_cache[:]
    os.environ["FAKE_IMAGE_OUT"], os.environ["FAKE_IMAGE_RC"] = out, rc
    assert server._own_image_ref() == want, (out, rc, server._own_image_ref())
assert "inspect -f {{.Image}} selfcid000000" in open(os.path.join(fake, "calls")).read()
# Read once: the image of a running container does not change.
del server._own_image_cache[:]
os.environ["FAKE_IMAGE_OUT"], os.environ["FAKE_IMAGE_RC"] = "sha256:" + hexid, "0"
assert server._own_image_ref() == "sha256:" + hexid
os.environ["FAKE_IMAGE_OUT"] = "sha256:" + "cd" * 32
assert server._own_image_ref() == "sha256:" + hexid

# isolated_scan_sibling: own image and the mode's own input.
own = "sha256:" + hexid
server._own_image_ref = lambda: own
server.firmware_capable = lambda: True
server.aibom_capable = lambda: True
up = server.UPLOAD_DIR + "/tok/in.bin"
cases = {
    "ROOTFS": ({"TARGET_DIR": "/scan/root"}, {"target_dir": "/scan/root"}),
    "BINARY": ({"TARGET_FILE": up}, {"upload_file": up}),
    "MODELFILE": ({"TARGET_FILE": up}, {"upload_file": up}),
    "FIRMWARE": ({"TARGET_FILE": up}, {"upload_file": up}),
    "ANALYZE": ({"ANALYZE_SBOM": up}, {"upload_file": up}),
    "AIBOM": ({"MODEL_ID": "openai/clip"}, {"model_id": "openai/clip"}),
}
for mode, (env, extra) in cases.items():
    sib, why = server.isolated_scan_sibling(mode, env)
    assert why is None and sib == dict({"image": own, "own_image": True}, **extra), (mode, sib, why)
sib, _ = server.isolated_scan_sibling("ANALYZE", {"YOCTO_BUILD_DIR": "/scan/poky"})
assert sib == {"image": own, "own_image": True, "yocto_build_dir": "/scan/poky"}, sib
# Without the tools in this image: the dedicated image, pulled as before.
server.firmware_capable = lambda: False
server.aibom_capable = lambda: False
sib, _ = server.isolated_scan_sibling("FIRMWARE", {"TARGET_FILE": up})
assert sib == {"image": server.FIRMWARE_IMAGE, "own_image": False, "upload_file": up}, sib
sib, _ = server.isolated_scan_sibling("AIBOM", {"MODEL_ID": "o/m"})
assert sib == {"image": server.AIBOM_IMAGE, "own_image": False, "model_id": "o/m"}, sib
# The own image cannot be read: no sibling, a reason, and no fallback to here.
server._own_image_ref = lambda: None
sib, why = server.isolated_scan_sibling("ROOTFS", {"TARGET_DIR": "/scan/root"})
assert sib is None and "docker inspect" in why and "rootfs" in why, (sib, why)
assert "DOCKER_HOST" not in why, why
os.environ["DOCKER_HOST"] = "tcp://10.0.0.5:2375"
sib, why = server.isolated_scan_sibling("BINARY", {"TARGET_FILE": "/x"})
assert sib is None and "DOCKER_HOST" in why and "does not hold this container" in why, why
del os.environ["DOCKER_HOST"]
assert set(server._ISOLATED_MODES) == {"ROOTFS", "BINARY", "ANALYZE", "FIRMWARE", "AIBOM", "MODELFILE", "AIDECLARE", "DATASET"}
assert not set(server._ISOLATED_MODES) & set(server._SIBLING_ENGINE_MODES)
assert set(server._ISOLATED_MODES) <= set(server._SIBLING_MODES)
# An IMAGE scan of a target read without the engine gets the same sibling,
# with its target.
server._own_image_ref = lambda: own
sib, why = server.isolated_scan_sibling("IMAGE", {"TARGET_IMAGE": "registry:alpine:3.20"})
assert why is None and sib == {"image": own, "own_image": True, "target_image": "registry:alpine:3.20"}, sib
for ref, needs in (("registry:alpine", False), ("docker-archive:/s/a.tar", False),
                   ("oci-archive:/s/a.tar", False), ("oci-dir:/s/a", False),
                   ("alpine:3.20", True), ("docker:alpine", True), (None, True)):
    assert server._sibling_needs_engine("IMAGE", ref) is needs, ref
# engine_open_to_containers: a plain TCP engine (no DOCKER_TLS_VERIFY, which
# the docker CLI takes as on for any non-empty value); not a socket, ssh, a
# named pipe or a TLS engine.
os.environ.pop("DOCKER_TLS_VERIFY", None)
for host, tls, want in (("tcp://10.0.0.5:2375", None, True), (" TCP://h:2375 ", None, True),
                        ("http://h:2375", None, True), ("tcp://h:2376", "1", False),
                        ("tcp://h:2376", "0", False), ("tcp://h:2375", "", True),
                        ("unix:///var/run/docker.sock", None, False), ("ssh://u@h", None, False),
                        ("npipe:////./pipe/docker_engine", None, False), ("", None, False), (None, None, False)):
    os.environ.pop("DOCKER_HOST", None)
    os.environ.pop("DOCKER_TLS_VERIFY", None)
    if host is not None:
        os.environ["DOCKER_HOST"] = host
    if tls is not None:
        os.environ["DOCKER_TLS_VERIFY"] = tls
    assert server.engine_open_to_containers() is want, (host, tls)
os.environ.pop("DOCKER_HOST", None)
os.environ.pop("DOCKER_TLS_VERIFY", None)
server._own_image_ref = lambda: None

# run_sibling_scan with the own image: never pulled or refreshed, and refused
# when the engine does not have it.
captured, pulls, refreshes, wanted = {}, [], [], []
def fake_stream(args, on_log, on_progress=None, cancel=None, container=None, env=None,
                on_deepcve_progress=None):
    captured["args"] = args
    return 0
server._stream_cmd = fake_stream
server._pull_image = lambda image, *a, **k: pulls.append(image)
server.refresh_sibling_image_quietly = lambda image, *a, **k: refreshes.append(image)
def fake_mounts(cid, want, why=None, **kw):
    wanted.append(list(want))
    return []
server._sibling_scan_mounts = fake_mounts
server._mounted_here = lambda path: False
present = {own: True}
server._sibling_image_present = lambda image: present.get(image, False)
run_out = server.OUTPUT_DIR + "/iso_1"
upfile = os.path.join(server.UPLOAD_DIR, "isotok", "model.gguf")
os.makedirs(os.path.dirname(upfile), exist_ok=True)
open(upfile, "w").close()
rc = server.run_sibling_scan(own, "MODELFILE", run_out, lambda ln: None, upload_file=upfile,
                             own_image=True, extra_env={"PROJECT_NAME": "p", "PROJECT_VERSION": "1"})
a = captured["args"]
assert rc == 0 and pulls == [] and refreshes == [], (rc, pulls, refreshes)
assert "MODE=MODELFILE" in a and ("TARGET_FILE=%s" % upfile) in a, a
assert a[a.index("type=bind,source=/dev/null,target=/var/run/docker.sock") - 1] == "--mount", a
assert "/var/run/docker.sock:/var/run/docker.sock" not in a, a
assert a[-1] == own, a
assert wanted[-1] == [(run_out, False), (os.path.dirname(upfile), True)], wanted[-1]
captured.clear()
present.clear()
logs = []
rc = server.run_sibling_scan(own, "BINARY", run_out, logs.append, upload_file=upfile, own_image=True)
assert rc == -1 and "args" not in captured and pulls == [], (rc, captured, pulls)
assert any("own image" in ln for ln in logs), logs
present[own] = True

# Trivy's cache: this container's (TRIVY_CACHE_DIR, mount carried with the
# others) by name; otherwise one named volume shared by the siblings; nothing
# when a mount already sits at /trivy-cache.
vol = "type=volume,source=bomlens-trivy-cache,target=/trivy-cache"
captured.clear()
server.run_sibling_scan(own, "BINARY", run_out, lambda ln: None, upload_file=upfile, own_image=True,
                        extra_env={"TRIVY_CACHE_DIR": "/trivy-cache", "TRIVY_CACHE_BACKEND": "memory"})
a = captured["args"]
assert vol not in a and not any(x.startswith("TRIVY_CACHE_DIR=") for x in a), a
assert any(a[i] == "-e" and a[i + 1] == "TRIVY_CACHE_DIR" for i in range(len(a) - 1)), a
assert any(a[i] == "-e" and a[i + 1] == "TRIVY_CACHE_BACKEND" for i in range(len(a) - 1)), a
os.environ.pop("TRIVY_CACHE_DIR", None)
captured.clear()
server.run_sibling_scan(own, "BINARY", run_out, lambda ln: None, upload_file=upfile, own_image=True)
a = captured["args"]
assert a[a.index(vol) - 1] == "--mount" and "TRIVY_CACHE_DIR=/trivy-cache" in a, a
assert a.index(vol) < a.index(own), a
server._mounted_here = lambda path: path == "/trivy-cache"
captured.clear()
server.run_sibling_scan(own, "BINARY", run_out, lambda ln: None, upload_file=upfile, own_image=True)
a = captured["args"]
assert vol not in a and a[a.index("TRIVY_CACHE_DIR=/trivy-cache") - 1] == "-e", a
server._mounted_here = lambda path: False
# A database mounted at Trivy's own cache path (or /trivy-db) is used as it is.
server._trivy_db_mounted = lambda: True
captured.clear()
server.run_sibling_scan(own, "BINARY", run_out, lambda ln: None, upload_file=upfile, own_image=True)
a = captured["args"]
assert vol not in a and not any("TRIVY_CACHE_DIR" in x for x in a), a
server._trivy_db_mounted = lambda: False

# A Yocto build directory with no SBOM: read in place, read-only, ANALYZE
# only and only inside a scan root, with its staged declaration file.
ydir = os.path.join(work, "iso-poky")
os.makedirs(ydir, exist_ok=True)
server.ALLOWED_SCAN_ROOTS.append(ydir)
os.makedirs(run_out, exist_ok=True)
staged = os.path.join(run_out, server.DECLARED_COPY_NAME)
open(staged, "w").write("{}")
captured.clear()
rc = server.run_sibling_scan(own, "ANALYZE", run_out, lambda ln: None, yocto_build_dir=ydir, own_image=True,
                             extra_env={"DECLARED_COMPONENTS_FILES": staged})
a = captured["args"]
assert rc == 0 and ("YOCTO_BUILD_DIR=%s" % ydir) in a, a
assert not any(x.startswith("ANALYZE_SBOM=") for x in a), a
assert ("DECLARED_COMPONENTS_FILES=%s" % staged) in a, a
assert wanted[-1] == [(run_out, False), (ydir, True)], wanted[-1]
captured.clear()
assert server.run_sibling_scan(own, "ROOTFS", run_out, lambda ln: None, yocto_build_dir=ydir,
                               own_image=True) == -1 and "args" not in captured
server.ALLOWED_SCAN_ROOTS.remove(ydir)
assert server.run_sibling_scan(own, "ANALYZE", run_out, lambda ln: None, yocto_build_dir=ydir,
                               own_image=True) == -1 and "args" not in captured

# The opt-in weight check of an AI model scan reaches the sibling.
captured.clear()
server.run_sibling_scan(own, "AIBOM", run_out, lambda ln: None, model_id="o/m", own_image=True,
                        extra_env={"VERIFY_MODEL_WEIGHTS": "true"})
assert "VERIFY_MODEL_WEIGHTS=true" in captured["args"], captured["args"]
captured.clear()
server.run_sibling_scan(own, "AIBOM", run_out, lambda ln: None, model_id="o/m", own_image=True,
                        extra_env={"VERIFY_MODEL_WEIGHTS": "yes;id"})
assert not any("VERIFY_MODEL_WEIGHTS" in x for x in captured["args"]), captured["args"]

# An IMAGE sibling of a registry: target: no socket, the target, and the
# registry settings an in-process run read, by name; BOMLENS_REGISTRY_AUTH_FILE
# as its own file mount. No other mode gets them.
real_file_mount = server._sibling_file_mount
file_mounts = []
def fake_file_mount(cid, path, why):
    file_mounts.append(path)
    return server._SiblingMounts(["--mount", "type=bind,source=/h%s,target=%s,readonly" % (path, path)])
server._sibling_file_mount = fake_file_mount
reg_env = {"SYFT_REGISTRY_AUTH_USERNAME": "u", "SYFT_REGISTRY_AUTH_PASSWORD": "reg-secret",
           "DOCKER_CONFIG": "/cfg", "BOMLENS_REGISTRY_AUTH_FILE": "/cfg/auth.json"}
os.environ.update(reg_env)
captured.clear()
rc = server.run_sibling_scan(own, "IMAGE", run_out, lambda ln: None, target_image="registry:alpine:3.20",
                             own_image=True)
a = captured["args"]
assert rc == 0 and "TARGET_IMAGE=registry:alpine:3.20" in a and "MODE=IMAGE" in a, a
assert "type=bind,source=/dev/null,target=/var/run/docker.sock" in a, a
assert "/var/run/docker.sock:/var/run/docker.sock" not in a, a
for k in ("SYFT_REGISTRY_AUTH_USERNAME", "SYFT_REGISTRY_AUTH_PASSWORD", "DOCKER_CONFIG",
          "BOMLENS_REGISTRY_AUTH_FILE"):
    assert a[a.index(k) - 1] == "-e", (k, a)
assert "reg-secret" not in " ".join(a), a
# DOCKER_CONFIG: only its config.json is given, as its own file mount.
assert file_mounts == ["/cfg/config.json", "/cfg/auth.json"], file_mounts
assert "type=bind,source=/h/cfg/config.json,target=/cfg/config.json,readonly" in a, a
assert not any(("/cfg", True) in w for w in wanted), wanted
assert "type=bind,source=/h/cfg/auth.json,target=/cfg/auth.json,readonly" in a, a
captured.clear()
server.run_sibling_scan(own, "BINARY", run_out, lambda ln: None, upload_file=upfile, own_image=True)
assert not set(reg_env) & set(captured["args"]), captured["args"]
# A file that cannot be given leaves the image read without it, with a warning.
server._sibling_file_mount = lambda cid, path, why: why.append("not a regular file")
logs = []
captured.clear()
rc = server.run_sibling_scan(own, "IMAGE", run_out, logs.append, target_image="registry:alpine",
                             own_image=True)
assert rc == 0 and "BOMLENS_REGISTRY_AUTH_FILE" not in captured["args"], captured["args"]
assert any("BOMLENS_REGISTRY_AUTH_FILE" in ln and "not a regular file" in ln for ln in logs), logs
server._sibling_file_mount = real_file_mount
# A DOCKER_CONFIG whose config.json cannot be given (none there, or one the
# scan container could not see) is not named to it, with a warning; the scan
# still starts.
def config_refusing_file_mount(cid, path, why):
    if path == "/cfg/config.json":
        why.append("not a regular file")
        return None
    return fake_file_mount(cid, path, why)
server._sibling_file_mount = config_refusing_file_mount
logs = []
captured.clear()
rc = server.run_sibling_scan(own, "IMAGE", run_out, logs.append, target_image="registry:alpine",
                             own_image=True)
a = captured["args"]
assert rc == 0 and "DOCKER_CONFIG" not in a and not any("config.json" in x for x in a), a
assert "SYFT_REGISTRY_AUTH_USERNAME" in a and "BOMLENS_REGISTRY_AUTH_FILE" in a, a
assert any(ln.startswith("[WARN] DOCKER_CONFIG (/cfg)") and "not a regular file" in ln for ln in logs), logs
server._sibling_file_mount = real_file_mount
server._sibling_scan_mounts = fake_mounts
for k in reg_env:
    os.environ.pop(k)
# An image by name or docker: is saved from the engine for its sibling
# (save_engine_image); an image other schemes name is not.
for ref, saved in (("alpine:3.20", True), ("docker:alpine", True), ("localhost:5000/a/b:1", True),
                   ("podman:alpine", False), ("containerd:alpine", False), ("registry:alpine", False),
                   ("docker-archive:/a.tar", False), ("oci-dir:/a", False), ("dir:/x", False),
                   ("", False), (None, False)):
    assert server.image_saved_from_engine(ref) is saved, ref
# run_sibling_scan with the saved image: no socket, the reference as given,
# the file alone (bound alone in the guard-state folder too), what the engine
# lists from the allowlists, and no registry settings (nothing is pulled).
import shutil
state = tempfile.mkdtemp(dir=work)
os.environ["BOMLENS_STATE_DIR"] = state
assert server.image_save_root() == os.path.join(os.path.realpath(state), "image-save")
sv_dir = os.path.join(server.image_save_root(), "run_7")
os.makedirs(sv_dir)
sv = os.path.join(sv_dir, "image.tar")
open(sv, "w").close()
binds = []
def alone_file_mount(cid, path, why, bind_alone=False):
    binds.append((path, bind_alone))
    return server._SiblingMounts(["--mount", "type=bind,source=/h%s,target=%s,readonly" % (path, path)])
server._sibling_file_mount = alone_file_mount
os.environ.update(reg_env)
captured.clear()
rc = server.run_sibling_scan(own, "IMAGE", run_out, lambda ln: None, target_image="docker:alpine:3.20",
                             own_image=True, image_archive=sv,
                             image_repo_digests=["alpine@sha256:" + "a" * 64, "alpine@sha256:$(id)"],
                             image_repo_tags=["alpine:3.20", "alpine:latest", "-x y"])
a = captured["args"]
assert rc == 0 and "TARGET_IMAGE=docker:alpine:3.20" in a and ("TARGET_IMAGE_ARCHIVE=%s" % sv) in a, a
assert "TARGET_IMAGE_REPO_DIGESTS=alpine@sha256:" + "a" * 64 in a, a
assert "TARGET_IMAGE_REPO_TAGS=alpine:3.20 alpine:latest" in a, a
assert "type=bind,source=/dev/null,target=/var/run/docker.sock" in a, a
assert "/var/run/docker.sock:/var/run/docker.sock" not in a, a
assert ("type=bind,source=/h%s,target=%s,readonly" % (sv, sv)) in a and binds == [(sv, True)], (binds, a)
assert not set(reg_env) & set(a), a
# Only a file this server saved, for an image by name or docker:, in an IMAGE
# sibling.
for mode, kw in (("IMAGE", {"target_image": "alpine", "image_archive": "/etc/passwd"}),
                 ("IMAGE", {"target_image": "alpine", "image_archive": os.path.join(state, "image.tar")}),
                 ("IMAGE", {"target_image": "alpine", "image_archive": sv_dir + "/../run_7/image.tar"}),
                 ("IMAGE", {"target_image": "alpine", "image_archive": server.image_save_root() + "/../x/image.tar"}),
                 ("IMAGE", {"target_image": "registry:alpine", "image_archive": sv}),
                 ("IMAGE", {"target_image": "podman:alpine", "image_archive": sv}),
                 ("BINARY", {"upload_file": upfile, "image_archive": sv})):
    logs = []
    captured.clear()
    rc = server.run_sibling_scan(own, mode, run_out, logs.append, own_image=True, **kw)
    assert rc == -1 and "args" not in captured, (kw, rc)
    assert any("not one this server saved" in ln for ln in logs), (kw, logs)
# A saved image that cannot be given stops the sibling.
server._sibling_file_mount = lambda cid, path, why, bind_alone=False: why.append("the file is on no mount")
logs = []
captured.clear()
rc = server.run_sibling_scan(own, "IMAGE", run_out, logs.append, target_image="alpine", own_image=True,
                             image_archive=sv)
assert rc == -1 and "args" not in captured, rc
assert any("cannot be given to the image container" in ln and "on no mount" in ln for ln in logs), logs
server._sibling_file_mount = real_file_mount
for k in reg_env:
    os.environ.pop(k)
# The real file mount: a file in the guard-state folder (a bind mount that is
# not one of the user's folders, and that the sibling is not given) is bound
# alone with bind_alone, and left to its mount without.
real_container_mounts = server._container_mounts
server._container_mounts = lambda cid: [("bind", "", "/host/state", state, True, {})]
why = []
m = server._sibling_file_mount("cid", sv, why, bind_alone=True)
assert list(m) == ["--mount", 'type=bind,"source=/host/state/image-save/run_7/image.tar","target=%s",readonly' % sv], (m, why)
assert [c[0] for c in m.checks] == [sv], m.checks
m.close()
assert list(server._sibling_file_mount("cid", sv, [])) == []
server._container_mounts = lambda cid: [("volume", "v", "", state, True, {})]
why = []
assert server._sibling_file_mount("cid", sv, why, bind_alone=True) is None and "plain bind mount" in why[0], why
server._container_mounts = real_container_mounts
# save_engine_image: saved by image id into <root>/<run id>/image.tar; the
# folder is gone when the save fails or is cancelled (during the pull or the
# save), and old folders are swept.
real_inspect, real_pull = server.inspect_engine_image, server._pull_image
server.inspect_engine_image = lambda ref: {"id": "sha256:" + "f" * 64, "repo_tags": [ref],
                                           "repo_digests": [], "size": 1, "platform": "linux/amd64"}
save_calls = []
def save_stream(args, on_log, cancel=None, **kw):
    save_calls.append(args)
    open(args[3], "w").write("x")
    return 0
server._stream_cmd = save_stream
logs = []
info, why = server.save_engine_image("docker:alpine:3.20", "run_8", logs.append)
assert why is None and info["archive"] == os.path.join(server.image_save_root(), "run_8", "image.tar"), (info, why)
assert os.path.isfile(info["archive"]) and stat.S_IMODE(os.stat(info["dir"]).st_mode) == 0o700, info
assert save_calls == [["docker", "save", "-o", info["archive"], "sha256:" + "f" * 64]], save_calls
assert info["repo_tags"] == ["alpine:3.20"] and info["repo_digests"] == [], info
assert any("Saving alpine:3.20 (linux/amd64, 1 MB)" in ln for ln in logs), logs
shutil.rmtree(info["dir"])
def failing_save(args, on_log, cancel=None, **kw):
    open(args[3], "w").write("part")
    on_log("write /x: no space left on device")
    return 1
server._stream_cmd = failing_save
info, why = server.save_engine_image("alpine", "run_9", lambda ln: None)
assert info is None and "there is no space left in the web UI's state folder" in why, why
assert not os.path.exists(os.path.join(server.image_save_root(), "run_9"))
cancelled = [False]
def cancelled_save(args, on_log, cancel=None, **kw):
    open(args[3], "w").write("part")
    cancelled[0] = True
    return -15
server._stream_cmd = cancelled_save
info, why = server.save_engine_image("alpine", "run_10", lambda ln: None, cancel=lambda: cancelled[0])
assert info is None and why is None and not os.path.exists(os.path.join(server.image_save_root(), "run_10"))
server.inspect_engine_image = lambda ref: None
cancelled[0] = False
def cancelled_pull(ref, on_log, on_progress=None, cancel=None):
    cancelled[0] = True
    return -15, "unknown"
server._pull_image = cancelled_pull
save_calls[:] = []
server._stream_cmd = save_stream
info, why = server.save_engine_image("alpine", "run_11", lambda ln: None, cancel=lambda: cancelled[0])
assert info is None and why is None and save_calls == [], (info, why, save_calls)
assert not os.path.exists(os.path.join(server.image_save_root(), "run_11"))
for bad in ("..", ".", "a/b", ""):
    info, why = server.save_engine_image("alpine", bad, lambda ln: None)
    assert info is None and "cannot be saved" in why, (bad, why)
# The free space asked for: the image's size on the classic store, half of
# it on the containerd store (which saves compressed layers); a save that
# runs out of space anyway is the failing save above.
real_disk_usage, real_store = server.shutil.disk_usage, server.engine_uses_containerd_store
server.shutil.disk_usage = lambda path: shutil._ntuple_diskusage(10 ** 12, 0, 400 * 1024 * 1024)
server.inspect_engine_image = lambda ref: {"id": "sha256:" + "f" * 64, "repo_tags": [], "repo_digests": [],
                                           "size": 200 * 1024 * 1024, "platform": ""}
for containerd, fits in ((False, False), (True, True)):
    server.engine_uses_containerd_store = lambda: containerd
    info, why = server.save_engine_image("alpine", "run_store", lambda ln: None)
    assert (info is not None) is fits, (containerd, why)
    if info:
        shutil.rmtree(info["dir"])
    else:
        assert "needs at least 456 MB" in why and "400 MB are free" in why, why
server.shutil.disk_usage, server.engine_uses_containerd_store = real_disk_usage, real_store
# docker info's driver type tells the store.
for out, rc, want in (('[["driver-type","io.containerd.snapshotter.v1"]]', "0", True),
                      ('[["Backing Filesystem","extfs"]]', "0", False), ("null", "0", False),
                      ("not json", "0", False), ('[["driver-type","io.containerd.snapshotter.v1"]]', "1", False)):
    os.environ["FAKE_IMAGE_OUT"], os.environ["FAKE_IMAGE_RC"] = out, rc
    assert server.engine_uses_containerd_store() is want, (out, rc)
print("PASS-LINE: the image save asks for the image's size of free space on the classic store and half on the containerd store, read from docker info")
# Each folder names the web UI container that saved it and the engine it
# runs on; at the start a folder of this engine whose container is this one
# (restarted) or no longer runs goes, one of a web UI that still runs stays,
# one saved on another engine stays, and one with no owner is left to the
# age sweep.
real_self, real_running, real_engine = server._self_container_id, server._container_running, server.engine_identity
server._self_container_id = lambda: "c" * 64
server.engine_identity = lambda: "ENG1:AAAA"
server.inspect_engine_image = lambda ref: {"id": "sha256:" + "f" * 64, "repo_tags": [], "repo_digests": [],
                                           "size": 1, "platform": ""}
info, why = server.save_engine_image("alpine", "run_owned", lambda ln: None)
assert json.load(open(os.path.join(info["dir"], "owner"))) == {"container": "c" * 64, "engine": "ENG1:AAAA"}, why
folders = {}
for name, owner in (("run_gone", {"container": "a" * 64, "engine": "ENG1:AAAA"}),
                    ("run_live", {"container": "b" * 64, "engine": "ENG1:AAAA"}),
                    ("run_other_engine", {"container": "d" * 64, "engine": "ENG2:BBBB"}),
                    ("run_no_engine", {"container": "a" * 64}),
                    ("run_noowner", None), ("run_bad", {"container": "x y", "engine": "ENG1:AAAA"}),
                    ("run_text", "a" * 64)):
    folders[name] = os.path.join(server.image_save_root(), name)
    os.makedirs(folders[name])
    if owner:
        open(os.path.join(folders[name], "owner"), "w").write(
            owner if isinstance(owner, str) else json.dumps(owner))
asked = []
server._container_running = lambda cid: (asked.append(cid), cid == "b" * 64)[1]
server.sweep_orphaned_image_saves()
kept = ("run_live", "run_other_engine", "run_no_engine", "run_noowner", "run_bad", "run_text")
assert not os.path.exists(info["dir"]) and not os.path.exists(folders["run_gone"]), os.listdir(server.image_save_root())
assert all(os.path.isdir(folders[n]) for n in kept), os.listdir(server.image_save_root())
assert sorted(asked) == ["a" * 64, "b" * 64], asked
# With the engine's id unreadable nothing is removed.
server.engine_identity = lambda: ""
asked.clear()
server.sweep_orphaned_image_saves()
assert asked == [] and all(os.path.isdir(folders[n]) for n in kept)
for n in kept:
    shutil.rmtree(folders[n])
server._self_container_id, server._container_running, server.engine_identity = real_self, real_running, real_engine
# _container_running: only the engine's "false" or "no such container" is gone.
for out, rc, want in (("true", "0", True), ("false", "0", False), ("", "1", True)):
    os.environ["FAKE_IMAGE_OUT"], os.environ["FAKE_IMAGE_RC"] = out, rc
    assert server._container_running("a" * 12) is want, (out, rc)
# engine_identity: docker info's ID, in a checked shape.
for out, rc, want in (("ENG1:AAAA:BBBB", "0", "ENG1:AAAA:BBBB"), ("5b8c-uuid", "0", "5b8c-uuid"),
                      ("bad id", "0", ""), ("ENG1", "1", "")):
    os.environ["FAKE_IMAGE_OUT"], os.environ["FAKE_IMAGE_RC"] = out, rc
    assert server.engine_identity() == want, (out, rc)
print("PASS-LINE: at start the saves of a stopped or restarted web UI on the same engine go; a live web UI's, another engine's and an unowned folder stay")
old, new = (os.path.join(server.image_save_root(), n) for n in ("run_old", "run_new"))
os.makedirs(old)
os.makedirs(new)
os.utime(old, (1, 1))
server.sweep_image_saves()
assert not os.path.exists(old) and os.path.isdir(new) and os.path.isdir(sv_dir)
server.inspect_engine_image, server._pull_image = real_inspect, real_pull
server._pull_image = lambda image, *a, **k: pulls.append(image)
server._stream_cmd = fake_stream
os.environ.pop("BOMLENS_STATE_DIR")
# The sibling and the containers it starts carry this scan's own id.
for sid, want in (("c" * 32, True), ("C" * 32, False), ("c" * 31, False), (None, False)):
    captured.clear()
    rc = server.run_sibling_scan(own, "BINARY", run_out, lambda ln: None, upload_file=upfile, own_image=True,
                                 container_name="bomlens-sib-demo_1.0", scan_id=sid)
    a = captured["args"]
    has_label = any(a[i] == "--label" and a[i + 1] == "bomlens.scan=" + "c" * 32 for i in range(len(a) - 1))
    has_env = "BOMLENS_SCAN_ID=" + "c" * 32 in a
    assert rc == 0 and has_label is want and has_env is want, (sid, a)
    assert not any(str(x).startswith(("bomlens.scan=", "BOMLENS_SCAN_ID=")) for x in a) or want, (sid, a)
print("PASS-LINE: the scan container gets the scan's own id as a label and for the containers it starts, only in its checked shape")
# A run id too long for a container name: the name is shortened to a valid one with
# a hash of the whole id, and the run label and BOMLENS_RUN_ID keep the whole id, so
# a cancel and the leftover cleanup (both by label) still find the container.
_long = server.output_prefix("a" * 300, "1.0") + "_20261226-101010"
_nm = server.sibling_container_name(_long)
assert server._CONTAINER_RE.fullmatch(_nm) and len(_nm) <= 121 and _nm.startswith("bomlens-sib-"), _nm
assert _nm == server.sibling_container_name(_long) and _nm != server.sibling_container_name(_long[:-1] + "2")
assert server.sibling_container_name("demo_1.0") == "bomlens-sib-demo_1.0"
_inp = server.sibling_container_name(_long, "-input")
assert server._CONTAINER_RE.fullmatch(_inp) and len(_inp) <= 121 and _inp.endswith("-input"), _inp
captured.clear()
rc = server.run_sibling_scan(own, "BINARY", run_out, lambda ln: None, upload_file=upfile, own_image=True,
                             container_name=_nm, run_label=_long, scan_id="c" * 32)
a = captured["args"]
assert rc == 0 and a[a.index("--name") + 1] == _nm, a
assert any(a[i] == "--label" and a[i + 1] == "bomlens.run=" + _long for i in range(len(a) - 1)), a
assert "BOMLENS_RUN_ID=" + _long in a, a
print("PASS-LINE: a run id too long for a container name gets a shortened name with a hash, and the whole id as its run label")
# No sibling starts while the engine is reached over plain TCP.
os.environ["DOCKER_HOST"] = "tcp://10.0.0.5:2375"
logs = []
captured.clear()
rc = server.run_sibling_scan(own, "BINARY", run_out, logs.append, upload_file=upfile, own_image=True)
assert rc == -1 and "args" not in captured, (rc, captured)
assert any("without TLS" in ln for ln in logs), logs
os.environ["DOCKER_TLS_VERIFY"] = "1"
rc = server.run_sibling_scan(own, "BINARY", run_out, lambda ln: None, upload_file=upfile, own_image=True)
assert rc == 0 and "args" in captured, rc
os.environ.pop("DOCKER_HOST")
os.environ.pop("DOCKER_TLS_VERIFY")

# The usage scenario reaches every sibling that may assess AI risk, from the
# allowlist only.
for mode, kw in (("AIBOM", {"model_id": "o/m"}), ("MODELFILE", {"upload_file": upfile}),
                 ("ANALYZE", {"upload_file": upfile}), ("DATASET", {"dataset_ref": "hf:o/d"})):
    captured.clear()
    server.run_sibling_scan(own, mode, run_out, lambda ln: None, own_image=True,
                            extra_env={"AI_USAGE_CONTEXT": "product"}, **kw)
    assert "AI_USAGE_CONTEXT=product" in captured["args"], (mode, captured["args"])
    captured.clear()
    server.run_sibling_scan(own, mode, run_out, lambda ln: None, own_image=True,
                            extra_env={"AI_USAGE_CONTEXT": "x;id"}, **kw)
    assert not any("AI_USAGE_CONTEXT" in x for x in captured["args"]), (mode, captured["args"])

# A declaration is read in place as AI_DECLARATION_FILE; a dataset reference is
# passed after the handler's charset check again, and the hub credential by name.
os.environ["HF_TOKEN"] = "hf-secret-value"
captured.clear()
rc = server.run_sibling_scan(own, "AIDECLARE", run_out, lambda ln: None, upload_file=upfile, own_image=True)
a = captured["args"]
assert rc == 0 and ("AI_DECLARATION_FILE=%s" % upfile) in a and not any(x.startswith("TARGET_FILE=") for x in a), a
assert wanted[-1] == [(run_out, False), (os.path.dirname(upfile), True)], wanted[-1]
assert "HF_TOKEN" in a and "hf-secret-value" not in " ".join(a), a
captured.clear()
rc = server.run_sibling_scan(own, "DATASET", run_out, lambda ln: None, dataset_ref="https://figshare.com/x/1", own_image=True)
a = captured["args"]
assert rc == 0 and "DATASET_REF=https://figshare.com/x/1" in a and "HF_TOKEN" in a, a
assert wanted[-1] == [(run_out, False)], wanted[-1]
for bad, mode in (("-x", "DATASET"), ("a b", "DATASET"), ("a;id", "DATASET"), ("hf:o/d", "ANALYZE")):
    captured.clear()
    assert server.run_sibling_scan(own, mode, run_out, lambda ln: None, dataset_ref=bad,
                                   own_image=True) == -1 and "args" not in captured, bad
captured.clear()
server.run_sibling_scan(own, "BINARY", run_out, lambda ln: None, upload_file=upfile, own_image=True)
assert "HF_TOKEN" not in captured["args"], captured["args"]
del os.environ["HF_TOKEN"]
server._own_image_ref = lambda: own
sib, _ = server.isolated_scan_sibling("AIDECLARE", {"AI_DECLARATION_FILE": upfile})
assert sib == {"image": own, "own_image": True, "upload_file": upfile}, sib
sib, _ = server.isolated_scan_sibling("DATASET", {"DATASET_REF": "hf:o/d"})
assert sib == {"image": own, "own_image": True, "dataset_ref": "hf:o/d"}, sib

# Operator settings the in-process run inherited reach the sibling by name:
# the allowlisted prefixes and names, never a test fixture, never the CA
# variables extra-ca.sh derives here, and not twice what is already set.
opset = {"ENRICH_EOL": "false", "FW_UNPACK_TIMEOUT": "5", "UNPACK_MAX_KB": "9", "SOURCE_TREE_MAX": "7",
         "LICENSE_REGISTRY_API": "https://r.example", "LICENSE_REGISTRY_FIXTURE_DIR": "/fx",
         "CVE_BIN_TOOL_MODE": "offline", "AIBOM_VERIFY_MAX_FILES": "3", "SBOM_SIZE_CAP_BYTES": "99",
         "SIGN_SBOM": "true", "COSIGN_PASSWORD": "cosign-secret", "ENRICH_MALICIOUS": "false",
         "SSL_CERT_FILE": "/tmp/derived.pem", "REQUESTS_CA_BUNDLE": "/tmp/derived.pem"}
os.environ.update(opset)
try:
    captured.clear()
    server.run_sibling_scan(own, "BINARY", run_out, lambda ln: None, upload_file=upfile, own_image=True)
    a = captured["args"]
    named = [a[i + 1] for i in range(len(a) - 1) if a[i] == "-e"]
    for k in ("ENRICH_EOL", "FW_UNPACK_TIMEOUT", "UNPACK_MAX_KB", "SOURCE_TREE_MAX", "LICENSE_REGISTRY_API",
              "CVE_BIN_TOOL_MODE", "AIBOM_VERIFY_MAX_FILES", "SBOM_SIZE_CAP_BYTES", "SIGN_SBOM"):
        assert k in named, (k, named)
    # The signing password goes only with a key (none is set here).
    for k in ("LICENSE_REGISTRY_FIXTURE_DIR", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "ENRICH_MALICIOUS",
              "COSIGN_PASSWORD"):
        assert k not in named, (k, named)
    assert "ENRICH_MALICIOUS=false" in named, named
    assert "cosign-secret" not in " ".join(a), a
finally:
    for k in opset:
        os.environ.pop(k, None)
# Signing: the key reaches a sibling only when SIGN_SBOM=true. A key file in a
# user folder is bound alone, read-only (never its folder); one on another
# mount comes with it; a KMS reference goes by name; a linked key leaves the
# SBOM unsigned with a warning and the scan still runs.
keydir = os.path.join(server.OUTPUT_DIR, "keys")
os.makedirs(keydir, exist_ok=True)
key = os.path.join(keydir, "cosign.key")
open(key, "w").close()
os.symlink(key, os.path.join(keydir, "link.key"))
otherdir = os.path.join(work, "keys-mount")
os.makedirs(otherdir, exist_ok=True)
open(os.path.join(otherdir, "k.key"), "w").close()
server._container_mounts = lambda cid: [("bind", "", "/h/out", server.OUTPUT_DIR, True),
                                        ("bind", "", "/h/keys", otherdir, False)]
keyspec = server._mount_spec("bind", "/h/out/keys/cosign.key", key, True)
os.environ.update({"COSIGN_KEY": key, "COSIGN_PASSWORD": "cosign-secret"})
try:
    captured.clear()
    server.run_sibling_scan(own, "BINARY", run_out, lambda ln: None, upload_file=upfile, own_image=True)
    a = captured["args"]
    assert "COSIGN_KEY" not in a and "COSIGN_PASSWORD" not in a and keyspec not in a, a
    assert len(wanted[-1]) == 2, wanted[-1]
    os.environ["SIGN_SBOM"] = "true"
    captured.clear()
    server.run_sibling_scan(own, "BINARY", run_out, lambda ln: None, upload_file=upfile, own_image=True)
    a = captured["args"]
    assert a[a.index(keyspec) - 1] == "--mount" and a.index(keyspec) < a.index(own), a
    assert "COSIGN_KEY" in a and "COSIGN_PASSWORD" in a and "cosign-secret" not in " ".join(a), a
    assert len(wanted[-1]) == 2 and (keydir, True) not in wanted[-1], wanted[-1]
    assert not any('"target=%s"' % keydir in x for x in a), a
    for bad in (os.path.join(keydir, "link.key"), os.path.join(keydir, "missing.key"),
                os.path.join(keydir, "..", "keys", "cosign.key")):
        os.environ["COSIGN_KEY"] = bad
        captured.clear()
        logs = []
        rc = server.run_sibling_scan(own, "BINARY", run_out, logs.append, upload_file=upfile, own_image=True)
        a = captured["args"]
        assert rc == 0 and "COSIGN_KEY" not in a and "COSIGN_PASSWORD" not in a, (bad, a)
        assert any(ln.startswith("[WARN] COSIGN_KEY") and "not signed" in ln for ln in logs), (bad, logs)
    os.environ["COSIGN_KEY"] = os.path.join(otherdir, "k.key")
    captured.clear()
    server.run_sibling_scan(own, "BINARY", run_out, lambda ln: None, upload_file=upfile, own_image=True)
    a = captured["args"]
    assert "COSIGN_KEY" in a and not any("k.key" in x for x in a), a
    os.environ["COSIGN_KEY"] = "awskms:///alias/x"
    captured.clear()
    server.run_sibling_scan(own, "BINARY", run_out, lambda ln: None, upload_file=upfile, own_image=True)
    assert "COSIGN_KEY" in captured["args"] and len(wanted[-1]) == 2, (wanted[-1], captured["args"])
finally:
    for k in ("COSIGN_KEY", "COSIGN_PASSWORD", "SIGN_SBOM"):
        os.environ.pop(k, None)
    server._container_mounts = real_container_mounts

# in_container beyond the marker files: a Kubernetes pod, /etc/hostname or
# /etc/hosts from a runtime's per-container folder, a docker/containerd/
# kubepods/libpod cgroup. A host's own view of those folders, and an LXC
# cgroup alone (a server run straight in an LXC guest), are a host run.
fx = os.path.join(work, "proc-fx")
os.makedirs(fx, exist_ok=True)
server._CONTAINER_MARKERS_SET = False
server._CONTAINER_MARKERS = (os.path.join(fx, "no-marker"),)
server._K8S_SECRETS_DIR = os.path.join(fx, "no-k8s")
os.environ.pop("KUBERNETES_SERVICE_HOST", None)
H = "a" * 64
def mi(*lines):
    path = os.path.join(fx, "mountinfo")
    open(path, "w").write("".join(l + "\n" for l in lines))
    server._PROC_MOUNTINFO = path
def cg(text):
    path = os.path.join(fx, "cgroup")
    open(path, "w").write(text)
    server._PROC1_CGROUP = path
host_mi = ("30 1 8:1 / / rw - ext4 /dev/sda1 rw",
           "50 30 0:45 / /var/lib/docker/containers/%s/mounts/shm rw - tmpfs shm rw" % H,
           "51 30 8:1 /var/lib/kubelet/pods/0e3c1f2a-1b2c-4d5e-8f90-123456789abc/etc-hosts /var/lib/x rw - ext4 /dev/sda1 rw")
mi(*host_mi)
cg("0::/init.scope\n")
assert not server.in_container(), "a host is not a container"
cg("0::/lxc/guest1\n")
assert not server.in_container(), "an LXC cgroup alone is a host run"
for root in ("/var/lib/docker/containers/%s/hostname" % H,
             "/var/lib/containers/storage/overlay-containers/%s/userdata/hostname" % H,
             "/run/containerd/io.containerd.grpc.v1.cri/sandboxes/%s/hostname" % H):
    mi(*(host_mi + ("60 30 8:1 %s /etc/hostname rw - ext4 /dev/sda1 rw" % root,)))
    assert server.in_container(), root
mi(*(host_mi + ("61 30 8:1 /var/lib/kubelet/pods/0e3c1f2a-1b2c-4d5e-8f90-123456789abc/etc-hosts /etc/hosts rw - ext4 /dev/sda1 rw",)))
assert server.in_container()
mi(*host_mi)
for text in ("0::/system.slice/docker-%s.scope\n" % H, "0::/kubepods/besteffort/pod1\n",
             "0::/machine.slice/libpod-%s.scope\n" % H):
    cg(text)
    assert server.in_container(), text
cg("0::/init.scope\n")
os.environ["KUBERNETES_SERVICE_HOST"] = "10.96.0.1"
assert server.in_container()
del os.environ["KUBERNETES_SERVICE_HOST"]
os.makedirs(server._K8S_SECRETS_DIR)
assert server.in_container()
os.rmdir(server._K8S_SECRETS_DIR)
assert not server.in_container()

# A tmpfs at /trivy-cache, /trivy-db or Trivy's cache path is not a cache a
# sibling gets: the volume is attached instead.
server._mounted_here, server._trivy_db_mounted = real_mounted_here, real_trivy_db_mounted
os.environ.pop("TRIVY_CACHE_DIR", None)
os.environ.pop("XDG_CACHE_HOME", None)
home = os.environ.get("HOME") or "/root"
for fstype, carried in (("tmpfs", False), ("ext4", True)):
    for point in ("/trivy-db", os.path.join(home, ".cache", "trivy")):
        mi(host_mi[0], "70 30 0:50 / %s rw - %s x rw" % (point, fstype))
        assert server._trivy_db_mounted() is carried, (point, fstype)
    mi(host_mi[0], "70 30 0:50 / /trivy-cache rw - %s x rw" % fstype)
    assert server._mounted_here("/trivy-cache") is carried, fstype
mi(host_mi[0], "70 30 0:50 / /trivy-cache rw - tmpfs x rw", "71 30 0:51 / /trivy-db rw - tmpfs x rw")
captured.clear()
server.run_sibling_scan(own, "BINARY", run_out, lambda ln: None, upload_file=upfile, own_image=True)
assert vol in captured["args"] and "TRIVY_CACHE_DIR=/trivy-cache" in captured["args"], captured["args"]
PY
then
    pass_lines "$WORK/isolated-routing.out"
    pass "handed-in input scans route to a socketless sibling of the UI's own image (no pull, shared Trivy cache, Yocto manifests); an image saved from the engine reaches it alone, with what the engine lists, and its folder goes on failure, cancel and age"
else
    pass_lines "$WORK/isolated-routing.out"
    fail "isolated scan routing failed (see assertion above)"
fi

echo "== a scan of handed-in input runs in a sibling while the UI holds the socket (end to end) =="
# A real server with a fake docker on PATH, a stand-in socket and a container
# marker. When the own image cannot be read the scan stops with the reason and
# nothing is started. Then each handed-in input (root file system, received
# SBOM, binary, model file, a packaged installer, a Yocto build directory with
# an SPDX document and one with manifests only, a dataset) starts a sibling
# with /dev/null over the socket path, from the UI's own image (the installer
# from the firmware image, as this image has no unpacker), with its own input,
# and the in-process scanner is never run.
ISO="$WORK/iso"; mkdir -p "$ISO/bin" "$ISO/out" "$ISO/root/rootfs/etc" \
    "$ISO/root/poky/conf" "$ISO/root/poky/tmp/deploy/images/qemux86-64" \
    "$ISO/root/poky2/conf" "$ISO/root/poky2/tmp/deploy/images/qemux86-64"
echo 'ID=debian' > "$ISO/root/rootfs/etc/os-release"
echo 'BBLAYERS = "x"' > "$ISO/root/poky/conf/bblayers.conf"
cp "$ISO/root/poky/conf/bblayers.conf" "$ISO/root/poky2/conf/bblayers.conf"
printf '%s' '{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[{"type":"Tool","name":"bitbake"}]}' \
    > "$ISO/root/poky/tmp/deploy/images/qemux86-64/core-image-minimal.rootfs.spdx.json"
echo 'busybox core2_64 1.36.1' > "$ISO/root/poky2/tmp/deploy/images/qemux86-64/core-image-minimal.manifest"
: > "$ISO/sock"; : > "$ISO/marker"; mkdir -p "$ISO/state"
cat > "$ISO/bin/docker" <<'STUB'
#!/bin/bash
echo "docker $*" >> "$ISO_DIR/docker.log"
# An engine address where nothing listens, as the real CLI answers it.
if [ "${DOCKER_HOST:-}" = tcp://127.0.0.1:1 ]; then
    echo "Cannot connect to the Docker daemon at tcp://127.0.0.1:1. Is the docker daemon running?" >&2
    exit 1
fi
# A run records whether the image saved for it is there while it runs.
if [ "$1" = run ]; then
    for _a in "$@"; do
        case "$_a" in
          TARGET_IMAGE_ARCHIVE=*)
            _sv="${_a#TARGET_IMAGE_ARCHIVE=}"
            if [ -f "$_sv" ]; then echo "present $_sv" >> "$ISO_DIR/saved.log"; else echo "absent $_sv" >> "$ISO_DIR/saved.log"; fi ;;
        esac
    done
fi
# The engine's images: missing:1 is nowhere, pulled:1 only after a pull,
# huge:1 larger than any disk, localbuild:1 has no repository digest,
# armonly:1 is for another platform; the rest have two tags and a digest.
case "$1 $2" in
  "image inspect")
    ref="${*: -1}"
    case "$ref" in
      missing:1) echo "Error: No such image: $ref" >&2; exit 1 ;;
      pulled:1) [ -f "$ISO_DIR/pulled" ] || { echo "Error: No such image: $ref" >&2; exit 1; } ;;
    esac
    size=4096; arch=amd64; tags="[\"$ref\",\"alpine:latest\"]"
    digests="[\"alpine@sha256:$(printf 'a%.0s' $(seq 64))\",\"bad digest;id\"]"
    case "$ref" in
      huge:1) size=1000000000000000000 ;;
      localbuild:1) digests='[]'; tags='["localbuild:1"]' ;;
      armonly:1) arch=arm64 ;;
    esac
    printf '{"Id":"sha256:%s","RepoTags":%s,"RepoDigests":%s,"Size":%s,"Os":"linux","Architecture":"%s"}\n' \
        "$(printf 'f%.0s' $(seq 64))" "$tags" "$digests" "$size" "$arch"
    exit 0 ;;
  "save -o")
    printf 'saved image' > "$3"
    if [ -f "$ISO_DIR/save-fails" ]; then echo "Error response from daemon: write failed" >&2; exit 1; fi
    exit 0 ;;
  "pull missing:1")
    echo "Error response from daemon: manifest for missing:1 not found: manifest unknown: manifest unknown" >&2; exit 1 ;;
  "pull pulled:1")
    : > "$ISO_DIR/pulled"; echo "1: Pull complete"; exit 0 ;;
esac
case "$1 $2 $3" in
  "inspect -f {{.Image}}")
    [ -f "$ISO_DIR/no-image" ] && exit 1
    echo "sha256:$(printf 'e%.0s' $(seq 64))"; exit 0 ;;
  "inspect -f "*)
    printf '[{"Type":"bind","Name":"","Source":"%s","Destination":"%s","Mode":"","RW":true,"Propagation":"rprivate"},' "$ISO_DIR/out" "$ISO_DIR/out"
    printf '{"Type":"bind","Name":"","Source":"%s","Destination":"%s","Mode":"ro","RW":false,"Propagation":"rprivate"},' "$ISO_DIR/root" "$ISO_DIR/root"
    printf '{"Type":"bind","Name":"","Source":"%s","Destination":"%s","Mode":"","RW":true,"Propagation":"rprivate"}]\nnull\n""\n' "$ISO_DIR/state" "$ISO_DIR/state"
    exit 0 ;;
esac
exit 0
STUB
chmod +x "$ISO/bin/docker"
cat > "$ISO/bin/run-scan" <<'STUB'
#!/bin/sh
echo "in-process $MODE DOCKER_HOST=${DOCKER_HOST:-}${SOURCE_ROOT_HOST:+ SOURCE_ROOT_HOST=$SOURCE_ROOT_HOST}" >> "$ISO_DIR/inproc.log"
STUB
chmod +x "$ISO/bin/run-scan"
printf 'GGUF\003\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000' > "$ISO/m.gguf"
printf 'PK\005\006\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000' > "$ISO/lib.jar"
printf 'MZ installer' > "$ISO/setup.exe"
printf 'not really an image' > "$ISO/root/img.tar"
echo '{"auths":{}}' > "$ISO/root/config.json"
echo '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}' > "$ISO/in.cdx.json"
ISO_PORT=$((PORT + 21)); ISO_BASE="http://127.0.0.1:${ISO_PORT}"
ISO_DIR="$ISO" PATH="$ISO/bin:$PATH" SBOM_OUTPUT_DIR="$ISO/out" UI_PORT="$ISO_PORT" \
    SBOM_UI_SCAN_ROOTS="$ISO/root|/host/root" SBOM_RUN_SCAN="$ISO/bin/run-scan" \
    SBOM_DOCKER_SOCK="$ISO/sock" SBOM_CONTAINER_MARKERS="$ISO/marker" HOSTNAME=isoselfcid \
    DOCKER_CONFIG="$ISO/root" BOMLENS_STATE_DIR="$ISO/state" \
    python3 "$SERVER" > "$WORK/server-iso.log" 2>&1 &
ISO_PID=$!
disown "$ISO_PID" 2>/dev/null || true
# Up to 30 s for the server to answer: it starts slowly on a loaded host.
iso_wait() {
    local _
    for _ in $(seq 1 100); do
        curl -fsS "$1/capabilities" >/dev/null 2>&1 && return 0
        sleep 0.3
    done
    return 1
}
iso_sse() { curl -sN --max-time 30 --get "$@"; }
# iso_scan <base> <out-name> <query pairs...>
iso_scan() {
    local base="$1" name="$2"; shift 2
    local args=() kv
    for kv in "$@"; do args+=(--data-urlencode "$kv"); done
    iso_sse "${args[@]}" "$base/scan-stream" > "$ISO/$name.sse"
}
iso_up() {
    curl -fsS -F "kind=$1" -F "file=@$2" "$ISO_BASE/upload?kind=$1" \
        | python3 -c "import sys,json;print(json.load(sys.stdin).get('token',''))"
}
iso_ready=0
if iso_wait "$ISO_BASE"; then
    iso_ready=1
    # First, while the own image cannot be read (it is kept once read).
    : > "$ISO/no-image"
    iso_scan "$ISO_BASE" noimage project=isox version=1.0 source=rootfs-dir "target=$ISO/root/rootfs"
    rm -f "$ISO/no-image"
    iso_scan "$ISO_BASE" rootfs project=isor version=1.0 source=rootfs-dir "target=$ISO/root/rootfs"
    iso_scan "$ISO_BASE" analyze project=isoa version=1.0 source=sbom-upload "token=$(iso_up sbom "$ISO/in.cdx.json")"
    iso_scan "$ISO_BASE" binary project=isob version=1.0 source=package-upload "token=$(iso_up package "$ISO/lib.jar")"
    iso_scan "$ISO_BASE" modelfile project=isom version=1.0 source=model-upload "token=$(iso_up model "$ISO/m.gguf")" usage=product
    iso_scan "$ISO_BASE" firmware project=isof version=1.0 source=package-upload "token=$(iso_up package "$ISO/setup.exe")"
    iso_scan "$ISO_BASE" yocto project=isoy version=1.0 source=rootfs-dir "target=$ISO/root/poky"
    iso_scan "$ISO_BASE" yoctoman project=isoym version=1.0 source=rootfs-dir "target=$ISO/root/poky2"
    iso_scan "$ISO_BASE" dataset project=isod version=1.0 source=ai-model "target=https://figshare.com/articles/dataset/x/123"
    iso_scan "$ISO_BASE" imgreg project=isoir version=1.0 source=docker-image "target=registry:alpine:3.20"
    iso_scan "$ISO_BASE" imgar project=isoia version=1.0 source=docker-image "target=docker-archive:$ISO/root/img.tar"
    iso_scan "$ISO_BASE" imgname project=isoin version=1.0 source=docker-image "target=alpine:3.20"
    iso_scan "$ISO_BASE" imgdocker project=isodk version=1.0 source=docker-image "target=docker:localbuild:1"
    iso_scan "$ISO_BASE" imgpull project=isopl version=1.0 source=docker-image "target=pulled:1"
    iso_scan "$ISO_BASE" imgarm project=isoam version=1.0 source=docker-image "target=armonly:1"
    iso_scan "$ISO_BASE" imgmissing project=isomi version=1.0 source=docker-image "target=missing:1"
    iso_scan "$ISO_BASE" imghuge project=isohu version=1.0 source=docker-image "target=huge:1"
    : > "$ISO/save-fails"
    iso_scan "$ISO_BASE" imgsavefail project=isosf version=1.0 source=docker-image "target=alpine:3.20"
    rm -f "$ISO/save-fails"
    iso_scan "$ISO_BASE" imgpodman project=isopd version=1.0 source=docker-image "target=podman:alpine:3.20"
fi
kill "$ISO_PID" 2>/dev/null
# The engine reached over plain TCP (DOCKER_HOST, no DOCKER_TLS_VERIFY, an
# address where nothing listens) with the socket also mounted: a scan that
# needs a container of its own (a root file system scan) stops with that
# reason, before any docker command; a source scan reads the manifests without
# the build container, with a warning; an image scan of a registry: reference
# runs here as before.
python3 -c 'import sys,zipfile; z=zipfile.ZipFile(sys.argv[1],"w"); z.writestr("app/package.json","{}"); z.close()' "$ISO/src.zip"
ISO3_PORT=$((PORT + 23)); ISO3_BASE="http://127.0.0.1:${ISO3_PORT}"
ISO_DIR="$ISO" PATH="$ISO/bin:$PATH" SBOM_OUTPUT_DIR="$ISO/out3" UI_PORT="$ISO3_PORT" \
    SBOM_UI_SCAN_ROOTS="$ISO/root|/host/root" SBOM_RUN_SCAN="$ISO/bin/run-scan" \
    SBOM_DOCKER_SOCK="$ISO/sock" SBOM_CONTAINER_MARKERS="$ISO/marker" HOSTNAME=isoselfcid \
    SBOM_UI_HOST_DIR=/h DOCKER_HOST=tcp://127.0.0.1:1 \
    python3 "$SERVER" > "$WORK/server-iso3.log" 2>&1 &
ISO3_PID=$!
disown "$ISO3_PID" 2>/dev/null || true
if iso_wait "$ISO3_BASE"; then
    mv "$ISO/docker.log" "$ISO/docker-main.log"
    iso_scan "$ISO3_BASE" tcprootfs project=isotr version=1.0 source=rootfs-dir "target=$ISO/root/rootfs"
    _ztok=$(curl -fsS -F "kind=zip" -F "file=@$ISO/src.zip" "$ISO3_BASE/upload?kind=zip" \
        | python3 -c "import sys,json;print(json.load(sys.stdin).get('token',''))")
    iso_scan "$ISO3_BASE" tcpsource project=isots version=1.0 source=zip-upload "token=$_ztok"
    iso_scan "$ISO3_BASE" tcpimage project=isoti version=1.0 source=docker-image "target=registry:alpine:3.20"
    iso_scan "$ISO3_BASE" tcpname project=isotn version=1.0 source=docker-image "target=alpine:3.20"
    mv "$ISO/docker.log" "$ISO/docker3.log"
    mv "$ISO/docker-main.log" "$ISO/docker.log"
else
    iso_ready=0
fi
kill "$ISO3_PID" 2>/dev/null
# The same container case with an engine named by DOCKER_HOST but no docker
# command: the scan stops instead of running here. Outside a container (marker
# gone) it runs here, without the engine variables.
NOD="$ISO/nodocker"; mkdir -p "$NOD"
ln -s "$(command -v python3)" "$NOD/python3"
ISO2_PORT=$((PORT + 22)); ISO2_BASE="http://127.0.0.1:${ISO2_PORT}"
ISO_DIR="$ISO" PATH="$NOD" SBOM_OUTPUT_DIR="$ISO/out2" UI_PORT="$ISO2_PORT" \
    SBOM_UI_SCAN_ROOTS="$ISO/root|/host/root" SBOM_RUN_SCAN="$ISO/bin/run-scan" \
    SBOM_DOCKER_SOCK="$ISO/no-such.sock" SBOM_CONTAINER_MARKERS="$ISO/marker2" \
    DOCKER_HOST=tcp://127.0.0.1:1 DOCKER_TLS_VERIFY=1 \
    "$NOD/python3" "$SERVER" > "$WORK/server-iso2.log" 2>&1 &
ISO2_PID=$!
disown "$ISO2_PID" 2>/dev/null || true
if iso_wait "$ISO2_BASE"; then
    iso_scan "$ISO2_BASE" hostrun project=isoh version=1.0 source=rootfs-dir "target=$ISO/root/rootfs"
    : > "$ISO/marker2"
    iso_scan "$ISO2_BASE" nocli project=ison version=1.0 source=rootfs-dir "target=$ISO/root/rootfs"
else
    iso_ready=0
fi
kill "$ISO2_PID" 2>/dev/null
if [ "$iso_ready" = 1 ] && ISO_DIR="$ISO" python3 - <<'PY'
import os
d = os.environ["ISO_DIR"]
log = open(os.path.join(d, "docker.log")).read().splitlines()
runs = [ln for ln in log if ln.startswith("docker run ")]
own = "sha256:" + "e" * 64
fw = "ghcr.io/sktelecom/bomlens-firmware:latest"
up = "%s/out/.uploads/" % d
want = [("ROOTFS", own, "TARGET_DIR=%s/root/rootfs " % d),
        ("ANALYZE", own, "ANALYZE_SBOM=" + up),
        ("BINARY", own, "TARGET_FILE=" + up),
        ("MODELFILE", own, "TARGET_FILE=" + up),
        ("FIRMWARE", fw, "TARGET_FILE=" + up),
        ("ANALYZE", own, "ANALYZE_SBOM=%s/root/poky/tmp/deploy/images/qemux86-64/core-image-minimal.rootfs.spdx.json " % d),
        ("ANALYZE", own, "YOCTO_BUILD_DIR=%s/root/poky2 " % d),
        ("DATASET", own, "DATASET_REF=https://figshare.com/articles/dataset/x/123 "),
        ("IMAGE", own, "TARGET_IMAGE=registry:alpine:3.20 "),
        ("IMAGE", own, "TARGET_IMAGE=docker-archive:%s/root/img.tar " % d),
        ("IMAGE", own, "TARGET_IMAGE=alpine:3.20 -e TARGET_IMAGE_ARCHIVE=%s/state/image-save/" % d),
        ("IMAGE", own, "TARGET_IMAGE=docker:localbuild:1 -e TARGET_IMAGE_ARCHIVE=%s/state/image-save/" % d),
        ("IMAGE", own, "TARGET_IMAGE=pulled:1 -e TARGET_IMAGE_ARCHIVE=%s/state/image-save/" % d),
        ("IMAGE", own, "TARGET_IMAGE=armonly:1 -e TARGET_IMAGE_ARCHIVE=%s/state/image-save/" % d)]
assert len(runs) == len(want), "\n".join(runs)
for ln, (mode, image, inp) in zip(runs, want):
    assert " -e MODE=%s " % mode in ln, (mode, ln)
    assert "--mount type=bind,source=/dev/null,target=/var/run/docker.sock" in ln, ln
    assert "/var/run/docker.sock:/var/run/docker.sock" not in ln, ln
    # Each sibling is given folders of the user's, so it checks them first.
    assert " --entrypoint /bin/sh %s -c " % image in ln, (mode, ln)
    assert ln.endswith(' exec "$@" bomlens-mount-check /usr/local/bin/run-scan'), (mode, ln)
    assert " -e BOMLENS_MOUNT_CHECKS=" in ln, (mode, ln)
    assert inp in ln, (mode, inp, ln)
assert "YOCTO_FROM_BUILD=true" in runs[5] and "ANALYZE_SBOM" not in runs[6], runs[5:7]
# The saved image is given alone, read-only, at its own path.
assert '--mount type=bind,"source=%s/root/img.tar","target=%s/root/img.tar",readonly ' % (d, d) in runs[9], runs[9]
assert "AI_USAGE_CONTEXT=product" in runs[3], runs[3]
# The own image is never pulled; only the firmware image is refreshed, and
# an image scanned by name that the engine lacks is pulled through it.
assert [ln for ln in log if ln.startswith("docker pull")] == [
    "docker pull " + fw, "docker pull pulled:1", "docker pull missing:1"], log
# An image by name or docker: is saved from the engine by its id, into a
# folder of the run under the guard-state folder's image-save, given alone
# and read-only, with no socket, no registry settings, and what the engine
# lists for it (tags; digests that are plain references).
fid = "sha256:" + "f" * 64
sv_root = "%s/state/image-save/" % d
saves = [ln for ln in log if ln.startswith("docker save ")]
assert len(saves) == 5 and all(ln.startswith("docker save -o " + sv_root) and ln.endswith(
    "/image.tar " + fid) for ln in saves), saves
digest = "alpine@sha256:" + "a" * 64
for ln, ref, tags, digests in ((runs[10], "alpine:3.20", "alpine:3.20 alpine:latest", digest),
                               (runs[11], "docker:localbuild:1", "localbuild:1", ""),
                               (runs[12], "pulled:1", "pulled:1 alpine:latest", digest),
                               (runs[13], "armonly:1", "armonly:1 alpine:latest", digest)):
    arch = ln.split(" -e TARGET_IMAGE_ARCHIVE=", 1)[1].split(" ", 1)[0]
    assert arch.startswith(sv_root) and arch.endswith("/image.tar"), ln
    assert '--mount type=bind,"source=%s","target=%s",readonly ' % (arch, arch) in ln, ln
    assert " -e TARGET_IMAGE_REPO_TAGS=%s -e " % tags in ln, (tags, ln)
    assert " -e TARGET_IMAGE_REPO_DIGESTS=%s -e " % digests in ln, (digests, ln)
    assert "bad digest" not in ln and "SYFT_REGISTRY" not in ln, ln
    # The saved image was there while the scan ran, and is gone after it.
    assert not os.path.exists(os.path.dirname(arch)), arch
saved = open(os.path.join(d, "saved.log")).read().splitlines()
assert len(saved) == 4 and all(ln.startswith("present ") for ln in saved), saved
# Nothing saved is left behind, whatever the outcome.
assert os.listdir(sv_root) == [], os.listdir(sv_root)
sse = open(os.path.join(d, "imgname.sse")).read()
assert "Saving alpine:3.20 (linux/amd64, 1 MB) from the Docker engine" in sse, sse[-1500:]
assert "launching image in a sibling container" in sse and "event: done" in sse, sse[-1500:]
sse = open(os.path.join(d, "imgarm.sse")).read()
assert "Saving armonly:1 (linux/arm64, 1 MB)" in sse and "event: done" in sse, sse[-1500:]
sse = open(os.path.join(d, "imgpull.sse")).read()
assert "pulled:1 is not in the Docker engine: pulling it through the engine" in sse, sse[-1500:]
# A pull, a disk or a save that fails stops the scan with the reason, and no
# container starts.
for name, why in (("imgmissing", "Could not pull the image missing:1 through the Docker engine: "
                                 "no image has that name or tag."),
                  ("imghuge", "Not enough free space to save the image huge:1 for the scan container"),
                  ("imgsavefail", "Could not save the image alpine:3.20 from the Docker engine")):
    sse = open(os.path.join(d, name + ".sse")).read()
    assert "event: error" in sse and why in sse, (name, sse[-1500:])
    assert "launching image" not in sse, (name, sse[-1500:])
inproc = open(os.path.join(d, "inproc.log")).read().splitlines()
# Only a podman: image scan, the host-run scan and, with the engine over
# plain TCP, the source scan (without SOURCE_ROOT_HOST, so no build
# container) and the registry: and plain-name image scans ran here; only the
# image and source scans keep the engine variable.
assert inproc == ["in-process IMAGE DOCKER_HOST=", "in-process SOURCE DOCKER_HOST=tcp://127.0.0.1:1",
                  "in-process IMAGE DOCKER_HOST=tcp://127.0.0.1:1",
                  "in-process IMAGE DOCKER_HOST=tcp://127.0.0.1:1",
                  "in-process ROOTFS DOCKER_HOST="], inproc
# DOCKER_CONFIG names a whole folder of the user's (a scan root): only its
# config.json reaches the image siblings, alone and read-only, never the
# folder itself, and no other sibling gets either.
cfg = '--mount type=bind,"source=%s/root/config.json","target=%s/root/config.json",readonly ' % (d, d)
for i, ln in enumerate(runs):
    image_run = " -e MODE=IMAGE " in ln and "TARGET_IMAGE_ARCHIVE=" not in ln
    assert (cfg in ln) is image_run and (" -e DOCKER_CONFIG " in ln) is image_run, (i, ln)
    assert '"target=%s/root",' % d not in ln and '"target=%s/root"' % d not in ln, (i, ln)
for name in ("imgreg", "imgar"):
    sse = open(os.path.join(d, name + ".sse")).read()
    assert "launching image in a sibling container" in sse and "event: done" in sse, (name, sse[-1500:])
# Over plain TCP: no container at all, and the refusal comes before any
# docker command of the scan (no own-image lookup), so its reason is the one
# given even though the engine cannot be reached.
log3 = open(os.path.join(d, "docker3.log")).read().splitlines()
assert not [ln for ln in log3 if ln.startswith("docker run ") or "{{.Image}}" in ln], log3
sse = open(os.path.join(d, "tcprootfs.sse")).read()
assert "event: error" in sse and "without TLS" in sse and "The separate container the rootfs scan" in sse, sse[-1500:]
assert "docker inspect" not in sse and "Cannot connect" not in sse, sse[-1500:]
sse = open(os.path.join(d, "tcpsource.sse")).read()
assert "The separate container" not in sse and "event: done" in sse, sse[-1500:]
assert "[WARN] This web UI reaches the Docker engine over TCP without TLS" in sse, sse[-1500:]
assert "starts none and reads the manifests and lock files only" in sse, sse[-1500:]
sse = open(os.path.join(d, "tcpimage.sse")).read()
assert "without TLS" not in sse and "event: done" in sse, sse[-1500:]
for name, mode in (("rootfs", "rootfs"), ("analyze", "analyze"), ("binary", "binary"),
                   ("modelfile", "modelfile"), ("firmware", "firmware"), ("yocto", "analyze"),
                   ("yoctoman", "analyze"), ("dataset", "dataset")):
    sse = open(os.path.join(d, name + ".sse")).read()
    assert "launching %s in a sibling container" % mode in sse, (name, sse[-1500:])
    assert "event: done" in sse, (name, sse[-500:])
sse = open(os.path.join(d, "noimage.sse")).read()
assert "event: error" in sse and "docker inspect" in sse, sse[-1500:]
sse = open(os.path.join(d, "nocli.sse")).read()
assert "event: error" in sse and "no docker command" in sse, sse[-1500:]
PY
then
    pass "handed-in inputs (rootfs, SBOM, binary, model file, installer, Yocto document and manifests, dataset, registry: and saved images, and images by name or docker: saved from the engine by id, pulled first when missing, and removed after the scan) run in a socketless sibling; a failed pull, disk check or save stops the scan; no image or no docker command stops the scan; a host run drops DOCKER_HOST; a plain TCP engine starts no scan container (source scans read manifests only), its reason comes first; only the config.json of DOCKER_CONFIG is given"
else
    fail "isolated scan routing end to end failed" "$(tail -5 "$WORK/server-iso.log")"
fi

echo "== an upload is extracted and a repository cloned in a socketless container while the UI holds the socket =="
# A real server with a fake docker on PATH, a stand-in socket and a container
# marker. The fake docker runs the input container's command here, so the
# extracted or cloned tree is the one that command writes. A zip, a tarball
# (and one with a link out of it, refused with the same message), a wheel and
# a file:// repository each start one container with /dev/null over the
# socket path and no capability beyond file access; an extraction has no
# network and gets the archive alone, read-only; a clone gets its URL on
# stdin; neither gets the UI's other mounts (a cache here). A container that
# leaves a link out of an extracted tree, a device file, an unreadable folder
# or no repository folder fails the scan here; so does a UI whose own image
# cannot be read, before any container. The source
# scan itself still runs here afterwards (the wheel's in its own sibling).
PRE="$WORK/prep"; mkdir -p "$PRE/bin" "$PRE/out" "$PRE/root" "$PRE/cache"
echo "-----BEGIN CERTIFICATE-----" > "$PRE/out/ca.pem"; ln -s ca.pem "$PRE/out/ca-link.pem"
: > "$PRE/sock"; : > "$PRE/marker"
cat > "$PRE/bin/docker" <<'STUB'
#!/bin/bash
echo "docker $*" >> "$PRE_DIR/docker.log"
case "$1 $2 $3" in
  "inspect -f {{.Image}}")
    [ -f "$PRE_DIR/no-image" ] && exit 1
    echo "sha256:$(printf 'e%.0s' $(seq 64))"; exit 0 ;;
  "inspect -f "*)
    printf '[{"Type":"bind","Name":"","Source":"%s","Destination":"%s","Mode":"","RW":true,"Propagation":"rprivate"},' "$PRE_DIR/out" "$PRE_DIR/out"
    printf '{"Type":"bind","Name":"","Source":"%s","Destination":"%s","Mode":"","RW":true,"Propagation":"rprivate"},' "$PRE_DIR/cache" "$PRE_DIR/cache"
    printf '{"Type":"bind","Name":"","Source":"%s","Destination":"%s","Mode":"ro","RW":false,"Propagation":"rprivate"}]\nnull\n""\n' "$PRE_DIR/root" "$PRE_DIR/root"
    exit 0 ;;
esac
if [ "$1" = run ]; then
    # The input container: run its command here, from server.py on.
    args=("$@")
    for i in "${!args[@]}"; do
        if [ "${args[$i]}" = "--prepare-input" ]; then
            python3 -I "${args[$((i - 1))]}" "${args[@]:$i}"
            rc=$?
            dest="${args[$((i + 3))]:-}"
            if [ -f "$PRE_DIR/plant-link" ] && [ -n "$dest" ]; then ln -s /etc/passwd "$dest/planted"; fi
            if [ -f "$PRE_DIR/plant-fifo" ] && [ -n "$dest" ]; then mkfifo "$dest/planted"; fi
            if [ -f "$PRE_DIR/plant-locked" ] && [ -n "$dest" ]; then
                mkdir "$dest/locked" && mkfifo "$dest/locked/p" && chmod 300 "$dest/locked"
            fi
            # A clone's container that leaves a file where the repository was.
            if [ -f "$PRE_DIR/plant-suid" ] && [ -n "$dest" ]; then chmod 6755 "$dest/app/index.js"; fi
            if [ -f "$PRE_DIR/plant-repo" ]; then rm -rf "${args[$((i + 2))]}"; : > "${args[$((i + 2))]}"; fi
            exit $rc
        fi
    done
fi
exit 0
STUB
chmod +x "$PRE/bin/docker"
cat > "$PRE/bin/run-scan" <<'STUB'
#!/bin/sh
echo "in-process $MODE $(cd "${SOURCE_ROOT:-${TARGET_DIR:-/nonexistent}}" 2>/dev/null && find . -type f ! -path './.git/*' | sort | tr '\n' ' ')" >> "$PRE_DIR/inproc.log"
find "${SOURCE_ROOT:-/nonexistent}" -type f -perm /6000 >> "$PRE_DIR/suid.log" 2>/dev/null
STUB
chmod +x "$PRE/bin/run-scan"
python3 - "$PRE" <<'PY'
import io, os, sys, tarfile, zipfile
d = sys.argv[1]
with zipfile.ZipFile(os.path.join(d, "src.zip"), "w") as z:
    z.writestr("app/package.json", '{"name":"a"}')
    z.writestr("app/index.js", "1")
with zipfile.ZipFile(os.path.join(d, "pkg-1.0-py3-none-any.whl"), "w") as z:
    z.writestr("pkg-1.0.dist-info/METADATA", "Name: pkg\n")
def tar(name, link=None):
    with tarfile.open(os.path.join(d, name), "w:gz") as t:
        data = b'{"name":"t"}'
        ti = tarfile.TarInfo("proj/package.json"); ti.size = len(data)
        t.addfile(ti, io.BytesIO(data))
        if link:
            li = tarfile.TarInfo("proj/evil"); li.type = tarfile.SYMTYPE; li.linkname = link
            t.addfile(li)
tar("src.tar.gz"); tar("bad.tar.gz", "/etc")
PY
git init -q "$PRE/root/repo" && printf '{"name":"r"}' > "$PRE/root/repo/package.json" \
    && git -C "$PRE/root/repo" add package.json \
    && git -C "$PRE/root/repo" -c user.name=t -c user.email=t@example.invalid commit -qm init
PRE_PORT=$((PORT + 24)); PRE_BASE="http://127.0.0.1:${PRE_PORT}"
PRE_DIR="$PRE" PATH="$PRE/bin:$PATH" SBOM_OUTPUT_DIR="$PRE/out" UI_PORT="$PRE_PORT" \
    SBOM_UI_SCAN_ROOTS="$PRE/root|/host/root" SBOM_RUN_SCAN="$PRE/bin/run-scan" \
    SBOM_DOCKER_SOCK="$PRE/sock" SBOM_CONTAINER_MARKERS="$PRE/marker" HOSTNAME=preselfcid \
    BOMLENS_EXTRA_CA_CERTS="$PRE/out/ca.pem" \
    python3 "$SERVER" > "$WORK/server-prep.log" 2>&1 &
PRE_PID=$!
disown "$PRE_PID" 2>/dev/null || true
pre_up() {
    curl -fsS -F "kind=$1" -F "file=@$2" "$PRE_BASE/upload?kind=$1" \
        | python3 -c "import sys,json;print(json.load(sys.stdin).get('token',''))"
}
pre_scan() {
    local name="$1"; shift
    local args=() kv
    for kv in "$@"; do args+=(--data-urlencode "$kv"); done
    curl -sN --max-time 30 --get "${args[@]}" "$PRE_BASE/scan-stream" > "$PRE/$name.sse"
}
pre_ready=0
for _ in $(seq 1 30); do
    curl -fsS "$PRE_BASE/capabilities" >/dev/null 2>&1 && { pre_ready=1; break; }
    sleep 0.3
done
if [ "$pre_ready" = 1 ]; then
    # First, while the own image cannot be read (it is kept once read).
    : > "$PRE/no-image"
    pre_scan noimage project=prn version=1.0 source=zip-upload "token=$(pre_up zip "$PRE/src.zip")"
    rm -f "$PRE/no-image"
    pre_scan zip project=prz version=1.0 source=zip-upload "token=$(pre_up zip "$PRE/src.zip")"
    pre_scan tar project=prt version=1.0 source=zip-upload "token=$(pre_up zip "$PRE/src.tar.gz")"
    pre_scan badtar project=prb version=1.0 source=zip-upload "token=$(pre_up zip "$PRE/bad.tar.gz")"
    pre_scan whl project=prw version=1.0 source=package-upload "token=$(pre_up package "$PRE/pkg-1.0-py3-none-any.whl")"
    pre_scan git project=prg version=1.0 source=git-url "target=file://$PRE/root/repo"
    _pcid=$(curl -fsS -X POST -H "Content-Type: application/json" -d '{"token":"ghp_prepsecret123"}' "$PRE_BASE/git-cred" \
        | python3 -c "import sys,json;print(json.load(sys.stdin).get('credId',''))")
    pre_scan gittok project=prk version=1.0 source=git-url "target=https://no-such-host.invalid/o/r.git" "cred=$_pcid"
    : > "$PRE/plant-link"
    pre_scan planted project=prp version=1.0 source=zip-upload "token=$(pre_up zip "$PRE/src.zip")"
    rm -f "$PRE/plant-link"; : > "$PRE/plant-fifo"
    pre_scan fifo project=prf version=1.0 source=zip-upload "token=$(pre_up zip "$PRE/src.zip")"
    rm -f "$PRE/plant-fifo"; : > "$PRE/plant-locked"
    pre_scan locked project=prl version=1.0 source=zip-upload "token=$(pre_up zip "$PRE/src.zip")"
    rm -f "$PRE/plant-locked"; : > "$PRE/plant-repo"
    pre_scan norepo project=prr version=1.0 source=git-url "target=file://$PRE/root/repo"
    rm -f "$PRE/plant-repo"; : > "$PRE/plant-suid"
    pre_scan suid project=prs version=1.0 source=zip-upload "token=$(pre_up zip "$PRE/src.zip")"
    rm -f "$PRE/plant-suid"
    # The unreadable folder the scan left, so this test's folder can go.
    chmod -R u+rwx "$PRE/out" 2>/dev/null
fi
kill "$PRE_PID" 2>/dev/null
# The extra CA bundle reached through a link in the results folder cannot be
# given to the clone's container: the clone runs without it, and says why.
PRE2_PORT=$((PORT + 25)); PRE2_BASE="http://127.0.0.1:${PRE2_PORT}"
PRE_DIR="$PRE" PATH="$PRE/bin:$PATH" SBOM_OUTPUT_DIR="$PRE/out" UI_PORT="$PRE2_PORT" \
    SBOM_UI_SCAN_ROOTS="$PRE/root|/host/root" SBOM_RUN_SCAN="$PRE/bin/run-scan" \
    SBOM_DOCKER_SOCK="$PRE/sock" SBOM_CONTAINER_MARKERS="$PRE/marker" HOSTNAME=preselfcid \
    BOMLENS_EXTRA_CA_CERTS="$PRE/out/ca-link.pem" \
    python3 "$SERVER" > "$WORK/server-prep2.log" 2>&1 &
PRE2_PID=$!
disown "$PRE2_PID" 2>/dev/null || true
pre2_ready=0
for _ in $(seq 1 30); do
    curl -fsS "$PRE2_BASE/capabilities" >/dev/null 2>&1 && { pre2_ready=1; break; }
    sleep 0.3
done
if [ "$pre2_ready" = 1 ]; then
    curl -sN --max-time 30 --get --data-urlencode project=prc --data-urlencode version=1.0 \
        --data-urlencode source=git-url --data-urlencode "target=file://$PRE/root/repo" \
        "$PRE2_BASE/scan-stream" > "$PRE/calink.sse"
else
    pre_ready=0
fi
kill "$PRE2_PID" 2>/dev/null
if [ "$pre_ready" = 1 ] && PRE_DIR="$PRE" python3 - <<'PY'
import os
d = os.environ["PRE_DIR"]
log = open(os.path.join(d, "docker.log")).read().splitlines()
runs = [ln for ln in log if ln.startswith("docker run ") and " --prepare-input " in ln]
# The wheel's root file system scan runs in its own sibling, as before.
assert [ln for ln in log if ln.startswith("docker run ") and " -e MODE=ROOTFS " in ln
        and "TARGET_DIR=%s/out/.uploads/" % d in ln and "/extracted " in ln], log
ops = [ln.split(" --prepare-input ", 1)[1].split(" ", 1)[0] for ln in runs]
assert ops == ["extract", "extract", "extract", "extract-zip", "clone", "clone", "extract", "extract",
               "extract", "clone", "extract", "clone"], "\n".join(runs)
own = "sha256:" + "e" * 64
for ln, op in zip(runs, ops):
    assert "--mount type=bind,source=/dev/null,target=/var/run/docker.sock" in ln, ln
    assert "/var/run/docker.sock:/var/run/docker.sock" not in ln, ln
    assert " --entrypoint /bin/sh %s -c " % own in ln, ln
    if op == "clone":
        assert " bomlens-mount-check /bin/bash -c " in ln and " bomlens-prepare " in ln, ln
    else:
        assert " bomlens-mount-check python3 -I " in ln, ln
    assert " --rm -i --init " in ln, ln
    assert (" --cap-drop ALL --cap-add DAC_OVERRIDE"
            " --security-opt no-new-privileges --pids-limit 512 ") in ln, ln
    assert "%s/cache" % d not in ln, ln
    assert " --label bomlens.owner=" in ln and " --label bomlens.run=" in ln, ln
    assert (" --network none " in ln) is (op != "clone"), ln
    assert " -u %d:%d " % (os.getuid(), os.getgid()) in ln, ln
    # Of the user's folders only its own folder (and the archive) is given.
    assert '"target=%s/out",' % d not in ln and '"target=%s/root",' % d not in ln, ln
    if op != "clone":
        arch = ln.split(" --prepare-input %s " % op, 1)[1].split(" ")[0]
        assert arch.startswith(d + "/out/.uploads/"), ln
        assert '--mount type=bind,"source=%s","target=%s",readonly ' % (arch, arch) in ln, ln
    else:
        assert "BOMLENS_CLONE_URL" not in ln and "no-such-host" not in ln, ln
        # The extra CA bundle in the results folder: the file alone, read-only
        # (the last clone's is a link, so it is not given).
        ca = '--mount type=bind,"source=%s/out/ca.pem","target=%s/out/ca.pem",readonly ' % (d, d)
        given = ln is not runs[-1]
        assert (ca in ln) is given and (" -e BOMLENS_EXTRA_CA_CERTS " in ln) is given, ln
assert '"target=%s/root/repo",readonly' % d in runs[4], runs[4]
assert "ghp_prepsecret123" not in open(os.path.join(d, "docker.log")).read()
inproc = open(os.path.join(d, "inproc.log")).read().splitlines()
assert inproc == ["in-process SOURCE ./index.js ./package.json ",
                  "in-process SOURCE ./package.json ",
                  "in-process SOURCE ./package.json ",
                  "in-process SOURCE ./index.js ./package.json ",
                  "in-process SOURCE ./package.json "], inproc
def sse(name):
    return open(os.path.join(d, name + ".sse")).read()
for name in ("zip", "tar", "whl", "git"):
    assert "event: done" in sse(name) and "event: error" not in sse(name), (name, sse(name)[-1500:])
s = sse("badtar")
assert "event: error" in s and "unsafe link in archive" in s, s[-1500:]
s = sse("gittok")
assert "event: error" in s and "git clone failed" in s and "run.errorGitNetwork" in s, s[-1500:]
assert "ghp_prepsecret123" not in s, s
for name in ("planted", "fifo"):
    s = sse(name)
    assert "event: error" in s and "unsafe entry in archive: planted" in s, (name, s[-1500:])
s = sse("locked")
assert "event: error" in s and "unsafe entry in archive: locked" in s, s[-1500:]
s = sse("norepo")
assert "event: error" in s and "unsafe entry in repository: ." in s, s[-1500:]
# A set-user-ID or set-group-ID file the container left keeps its content, not the bit.
assert not open(os.path.join(d, "suid.log")).read().strip(), open(os.path.join(d, "suid.log")).read()
s = sse("suid")
assert "event: done" in s and "event: error" not in s, s[-1500:]
s = sse("calink")
assert "event: done" in s and "event: error" not in s, s[-1500:]
assert "[WARN] BOMLENS_EXTRA_CA_CERTS (%s/out/ca-link.pem) cannot be given to the repository clone container" % d in s, s[-1500:]
s = sse("noimage")
assert "event: error" in s and "Could not read which image this web UI runs from" in s, s[-1500:]
PY
then
    pass "zip, tarball and wheel uploads are extracted and a repository cloned in a socketless container (file capabilities only, no network for an extraction, the archive alone and read-only, the clone URL on stdin, no other mounts); a refused tarball link keeps its message; a link out of the tree, a device file, an unreadable folder or a missing repository left by that container fails the scan; a set-user-ID bit it left is cleared; the extra CA file in a user folder is given alone, read-only, and one that cannot be given is named; an unreadable own image stops it first"
else
    fail "input preparation in a socketless container failed (see assertion above)" "$(tail -5 "$WORK/server-prep.log")"
fi

echo "== input preparation: a cancel, a missing image, mounts that cannot be narrowed, OK then a failure =="
# The input container's failure paths, each ending with a reason and nothing
# left behind (no upload or clone folder, no container, no process): the
# UI's own image is not in the engine; this container's mounts cannot be read,
# or a file:// repository is on no mount that can be given, so the input
# container cannot be limited to its folders; the container prints
# OK and then exits non-zero; and the tab goes away while the container runs,
# which stops that container by name, removes the run's labelled containers and
# the prepared folder, and records the scan as cancelled.
PF="$WORK/prepfail"; mkdir -p "$PF/bin" "$PF/out" "$PF/root"
git init -q "$PF/root/repo" && echo '{}' > "$PF/root/repo/package.json" \
    && git -C "$PF/root/repo" add package.json \
    && git -C "$PF/root/repo" -c user.name=t -c user.email=t@example.invalid commit -qm init
: > "$PF/sock"; : > "$PF/marker"
cat > "$PF/bin/docker" <<'STUB'
#!/bin/bash
echo "docker $*" >> "$PF_DIR/docker.log"
case "$1 $2 $3" in
  "inspect -f {{.Image}}")
    echo "sha256:$(printf 'e%.0s' $(seq 64))"; exit 0 ;;
  "inspect -f "*)
    [ -f "$PF_DIR/no-mounts" ] && exit 1
    printf '[{"Type":"bind","Name":"","Source":"%s","Destination":"%s","Mode":"","RW":true,"Propagation":"rprivate"},' "$PF_DIR/out" "$PF_DIR/out"
    [ -f "$PF_DIR/no-root-mount" ] \
        || printf '{"Type":"bind","Name":"","Source":"%s","Destination":"%s","Mode":"ro","RW":false,"Propagation":"rprivate"},' "$PF_DIR/root" "$PF_DIR/root"
    printf '{"Type":"volume","Name":"pfvol","Source":"/var/lib/docker/volumes/pfvol/_data","Destination":"/pfvol","Mode":"","RW":true,"Propagation":""}]\nnull\n""\n'
    exit 0 ;;
  "image inspect "*)
    [ -f "$PF_DIR/no-image" ] && exit 1
    exit 0 ;;
esac
# The stopped input container is still listed under its run label (as a
# container that --rm has not yet removed would be), so the cleanup must
# remove it by id.
if [ "$1 $2" = "ps -aq" ] && [ -f "$PF_DIR/hanging" ]; then
    case " $* " in *" label=bomlens.run=pfc_1.0 "*) echo 0f1e2d3c4b5a ;; esac
    exit 0
fi
if [ "$1 $2" = "rm -f" ]; then rm -f "$PF_DIR/hanging"; exit 0; fi
if [ "$1" = run ]; then
    args=("$@")
    for i in "${!args[@]}"; do
        if [ "${args[$i]}" = "--prepare-input" ]; then
            if [ -f "$PF_DIR/hang" ]; then
                : > "$PF_DIR/hanging"
                exec -a prepfail-hang-sleep sleep 60
            fi
            python3 -I "${args[$((i - 1))]}" "${args[@]:$i}"
            rc=$?
            [ -f "$PF_DIR/ok-then-fail" ] && exit 3
            exit $rc
        fi
    done
fi
exit 0
STUB
chmod +x "$PF/bin/docker"
cat > "$PF/bin/run-scan" <<'STUB'
#!/bin/sh
echo "in-process $MODE" >> "$PF_DIR/inproc.log"
STUB
chmod +x "$PF/bin/run-scan"
python3 -c 'import sys,zipfile; z=zipfile.ZipFile(sys.argv[1],"w"); z.writestr("app/package.json","{}"); z.close()' "$PF/src.zip"
PF_PORT=$((PORT + 26)); PF_BASE="http://127.0.0.1:${PF_PORT}"
PF_DIR="$PF" PATH="$PF/bin:$PATH" SBOM_OUTPUT_DIR="$PF/out" UI_PORT="$PF_PORT" \
    SBOM_UI_SCAN_ROOTS="$PF/root|/host/root" \
    SBOM_RUN_SCAN="$PF/bin/run-scan" SBOM_DOCKER_SOCK="$PF/sock" SBOM_CONTAINER_MARKERS="$PF/marker" \
    HOSTNAME=pfselfcid BOMLENS_REATTACH_GRACE=1 BOMLENS_CANCEL_GRACE=2 \
    python3 "$SERVER" > "$WORK/server-prepfail.log" 2>&1 &
PF_PID=$!
disown "$PF_PID" 2>/dev/null || true
pf_up() {
    curl -fsS -F "kind=zip" -F "file=@$PF/src.zip" "$PF_BASE/upload?kind=zip" \
        | python3 -c "import sys,json;print(json.load(sys.stdin).get('token',''))"
}
pf_scan() {  # pf_scan <name> <max seconds> <query pairs...>
    local name="$1" max="$2"; shift 2
    local args=() kv
    for kv in "$@"; do args+=(--data-urlencode "$kv"); done
    curl -sN --max-time "$max" --get "${args[@]}" "$PF_BASE/scan-stream" > "$PF/$name.sse"
}
pf_ready=0
for _ in $(seq 1 30); do
    curl -fsS "$PF_BASE/capabilities" >/dev/null 2>&1 && { pf_ready=1; break; }
    sleep 0.3
done
if [ "$pf_ready" = 1 ]; then
    : > "$PF/no-image"
    pf_scan noimg 30 project=pfi version=1.0 source=zip-upload "token=$(pf_up)"
    rm -f "$PF/no-image"; : > "$PF/no-mounts"
    pf_scan nomounts 30 project=pfm version=1.0 source=zip-upload "token=$(pf_up)"
    rm -f "$PF/no-mounts"
    # The repository's folder is not among this container's mounts.
    : > "$PF/no-root-mount"
    pf_scan unmounted 30 project=pfu version=1.0 source=git-url "target=file://$PF/root/repo"
    rm -f "$PF/no-root-mount"
    : > "$PF/ok-then-fail"
    pf_scan okfail 30 project=pfo version=1.0 source=zip-upload "token=$(pf_up)"
    pf_scan okfailgit 30 project=pfg version=1.0 source=git-url "target=file://$PF/root/repo"
    rm -f "$PF/ok-then-fail"; : > "$PF/hang"
    # The tab goes away two seconds in, while the input container runs.
    pf_scan cancel 2 project=pfc version=1.0 source=zip-upload "token=$(pf_up)"
    rm -f "$PF/hang"
    # The scan ends on its own once the grace has passed: wait for it.
    for _ in $(seq 1 40); do
        [ -e "$PF/out/.cancelled/pfc_1.0.json" ] && ! pgrep -f prepfail-hang-sleep >/dev/null && break
        sleep 0.5
    done
    sleep 1
fi
kill "$PF_PID" 2>/dev/null
if [ "$pf_ready" = 1 ] && PF_DIR="$PF" python3 - <<'PY'
import json, os, subprocess
d = os.environ["PF_DIR"]
log = open(os.path.join(d, "docker.log")).read().splitlines()
def sse(name):
    return open(os.path.join(d, name + ".sse")).read()
def error(name):
    s = sse(name)
    assert "event: done" in s, (name, s[-1500:])
    for block in s.split("\n\n"):
        if block.startswith("event: error"):
            return json.loads(block.split("data: ", 1)[1])["detail"]
    raise AssertionError((name, s[-1500:]))
runs = [ln for ln in log if ln.startswith("docker run ")]
# No container for the missing image, the mounts that could not be read or
# a file:// repository on no mount that can be given.
assert len(runs) == 3, "\n".join(runs)
assert [r.split(" --prepare-input ", 1)[1].split(" ", 1)[0] for r in runs] == ["extract", "clone", "extract"], runs
e = error("noimg")
assert "this container's own image sha256:" in e and "is not in the engine" in e \
    and "archive extraction container is not started" in e, e
e = error("nomounts")
assert e.startswith("could not limit the archive extraction container to its own folder") \
    and "mounts could not be read" in e, e
e = error("unmounted")
assert e.startswith("could not limit the repository clone container to its own folder") \
    and "not on a mount that can be given" in e, e
# OK and then a non-zero exit is a failure, with its exit code.
assert error("okfail") == "archive extraction failed: exit code 3", error("okfail")
assert error("okfailgit") == "git clone failed: exit code 3", error("okfailgit")
# The cancel: the container stopped by name, the run's labelled containers
# removed, the scan recorded as cancelled, no run folder, no process.
assert "docker stop -t 2 bomlens-sib-pfc_1.0-input" in log, log
assert [ln for ln in log if ln.startswith("docker ps -aq ") and "label=bomlens.run=pfc_1.0" in ln], log
assert "docker rm -f 0f1e2d3c4b5a" in log, log
assert not os.path.exists(os.path.join(d, "hanging"))
assert os.path.exists(os.path.join(d, "out", ".cancelled", "pfc_1.0.json"))
assert not os.path.exists(os.path.join(d, "out", "pfc_1.0")), os.listdir(os.path.join(d, "out"))
assert subprocess.run(["pgrep", "-f", "prepfail-hang-sleep"], stdout=subprocess.DEVNULL).returncode != 0
# Nothing of any of these scans is left under the uploads folder, and none
# reached the scan itself.
left = os.listdir(os.path.join(d, "out", ".uploads"))
assert left == [], left
assert not os.path.exists(os.path.join(d, "inproc.log")), open(os.path.join(d, "inproc.log")).read()
PY
then
    pass "input preparation: a missing own image and unreadable mounts stop before any container, OK then a non-zero exit fails with its code, a cancel stops the container and leaves no folder or process"
else
    fail "input preparation failure paths (see assertion above)" "$(tail -5 "$WORK/server-prepfail.log")"
fi
pkill -f prepfail-hang-sleep 2>/dev/null

echo "== sibling containers get only their input and run folder (_sibling_scan_mounts) =="
# The firmware, AI model, received SBOM, root file system, binary and deep-CVE
# siblings and the SPDX export container are given this container's mounts
# with the user's folders narrowed to what each needs. Folders laid out like
# the launchers' mounts; docker inspect is stood in for by the rows each case
# gives. Real paths are checked against these folders, so the link rule is
# exercised for real.
SIBM="$WORK/sibm"
mkdir -p "$SIBM/src/proj/vendor" "$SIBM/src/rootfs" "$SIBM/out/run_1" "$SIBM/out/.uploads/tok" \
         "$SIBM/out/.srccopy/srccopy-0123456789abcdef" "$SIBM/out/.uploads/clone/repo" \
         "$SIBM/targets/mounted/build/tmp/deploy/spdx" "$SIBM/elsewhere" "$SIBM/state"
: > "$SIBM/out/.uploads/tok/fw.bin"
: > "$SIBM/targets/mounted/build/tmp/deploy/spdx/core-image.spdx.json"
ln -s ../elsewhere "$SIBM/src/link-out"
ln -s proj "$SIBM/src/link-in"
ln -s "$SIBM/src/proj" "$SIBM/outside-link"
mkdir -p "$SIBM/src/a,b"
INSPBIN="$WORK/inspbin"; mkdir -p "$INSPBIN"
cat > "$INSPBIN/docker" <<'STUB'
#!/bin/sh
[ "$1" = inspect ] || exit 0
[ -n "$FAKE_INSPECT_FAIL" ] && exit 1
cat "$FAKE_INSPECT"
STUB
chmod +x "$INSPBIN/docker"
if SBOM_OUTPUT_DIR="$SIBM/out" PATH="$INSPBIN:$PATH" FAKE_INSPECT="$WORK/inspect.txt" \
   python3 - "$ROOT_DIR" "$SIBM" "$WORK/inspect.txt" <<'PY'
import os, sys
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

M = sys.argv[2]
SRC, OUT, TGT = M + "/src", M + "/out", M + "/targets"
server.SRC_DIR = SRC
server.SCAN_TARGETS_PARENT = TGT
server.UPLOAD_DIR = OUT + "/.uploads"
server.ALLOWED_SCAN_ROOTS = [SRC, TGT + "/mounted"]
assert server.OUTPUT_DIR == OUT, server.OUTPUT_DIR

# _container_mounts reads docker inspect: .Mounts, .HostConfig.Mounts and
# .ProcessLabel, one JSON value a line.
import json
def inspect_out(points, specs=None, label=""):
    with open(sys.argv[3], "w") as fh:
        fh.write(json.dumps(points) + "\n" + json.dumps(specs) + "\n" + json.dumps(label) + "\n")
def point(kind, src, dst, rw=True, name="", mode="", prop=""):
    return {"Type": kind, "Name": name, "Source": src, "Destination": dst, "Mode": mode,
            "RW": rw, "Propagation": prop}
NOOPTS = {"propagation": "", "relabel": "", "level": "", "subpath": "", "nocopy": False, "nonrecursive": False,
          "ro_nonrecursive": False, "ro_force": False}
inspect_out([point("bind", "/home/u/proj", SRC, prop="rprivate"),
             point("volume", "/var/lib/docker/volumes/trivy/_data", "/trivy-cache", name="trivy")])
assert server._container_mounts("cid") == [
    ("bind", "", "/home/u/proj", SRC, True, NOOPTS),
    ("volume", "trivy", "/var/lib/docker/volumes/trivy/_data", "/trivy-cache", True, NOOPTS)], server._container_mounts("cid")
# The options a mount was made with: bind propagation, an SELinux relabel
# (the level only for a private one), a volume's sub-folder and no-copy flag,
# a bind that leaves out the mounts below it.
inspect_out([point("bind", "/home/u/proj", SRC, mode="Z", prop="rshared"),
             point("bind", "/home/u/c", "/c", mode="ro,z", rw=False, prop="rslave"),
             point("volume", "/var/lib/docker/volumes/v/_data", "/v", name="v", mode="nocopy"),
             point("bind", "/home/u/d", "/d", rw=False), point("bind", "/home/u/e", "/e", rw=False)],
            [{"Type": "volume", "Source": "v", "Target": "/v", "VolumeOptions": {"Subpath": "a/b"}},
             {"Type": "bind", "Source": "/home/u/proj", "Target": SRC + "/", "BindOptions": {"NonRecursive": True}},
             {"Type": "bind", "Source": "/home/u/d", "Target": "/d", "BindOptions": {"ReadOnlyNonRecursive": True}},
             {"Type": "bind", "Source": "/home/u/e", "Target": "/e",
              "BindOptions": {"Propagation": "rprivate", "ReadOnlyForceRecursive": True}}],
            "system_u:system_r:container_t:s0:c1,c2")
_r = server._container_mounts("cid")
assert _r[0][5] == dict(NOOPTS, propagation="rshared", relabel="Z", level="s0:c1,c2", nonrecursive=True), _r
assert _r[1][5] == dict(NOOPTS, propagation="rslave", relabel="z") and _r[1][4] is False, _r
assert _r[2][5] == dict(NOOPTS, subpath="a/b", nocopy=True), _r
assert _r[3][5] == dict(NOOPTS, ro_nonrecursive=True) and _r[4][5] == dict(NOOPTS, ro_force=True), _r
# A label that is not user:role:type:level gives no level.
inspect_out([point("bind", "/home/u/proj", SRC, mode="Z")], None, "unconfined; rm -rf")
assert server._container_mounts("cid")[0][5]["level"] == "", server._container_mounts("cid")
# A tab or a line break in a path, output that is not JSON, or a value of
# another kind: nothing is trusted.
for _bad in ([point("bind", "/home/u/a\tb", SRC)], [point("bind", "/home/u/a\nb", SRC)],
             [point("bind", "/home/u", "/x\ry")], [dict(point("bind", "/h", SRC), RW="true")], {"a": 1}):
    inspect_out(_bad)
    assert server._container_mounts("cid") is None, _bad
with open(sys.argv[3], "w") as fh:
    fh.write("bind\t\t/home/u/proj\t%s\ttrue\n" % SRC)
assert server._container_mounts("cid") is None
os.environ["FAKE_INSPECT_FAIL"] = "1"
assert server._container_mounts("cid") is None
assert server._sibling_scan_mounts("cid", [(OUT + "/run_1", False)]) is None
del os.environ["FAKE_INSPECT_FAIL"]

def rows(src_host="/home/u/proj", out_host="/home/u/proj/bomlens-output", out_kind="bind", extra=()):
    return [("bind", "", src_host, SRC, True),
            (out_kind, "outvol" if out_kind == "volume" else "", out_host, OUT, True),
            ("bind", "", "/mnt/fw-tree", TGT + "/mounted", False),
            ("bind", "", "/home/u/.local/state/bomlens/scan-guard", "/bomlens-state", True),
            ("bind", "", "/var/run/docker.sock", "/var/run/docker.sock", True),
            ("volume", "bomlens-trivy", "/var/lib/docker/volumes/bomlens-trivy/_data", "/trivy-cache", True),
            ("bind", "", "/home/u/ca.pem", "/bomlens-ca/extra.pem", False),
            ("tmpfs", "", "", "/scratch", True)] + list(extra)

current = [rows()]
server._container_mounts = lambda cid: current[0]
smounts = server._sibling_scan_mounts
spec = server._mount_spec
# The guard-state folder is not among them: only a scan asking for it gets it.
KEEP = ["--mount", spec("volume", "bomlens-trivy", "/trivy-cache", False),
        "--mount", spec("bind", "/home/u/ca.pem", "/bomlens-ca/extra.pem", True)]

def targets(out):
    return [v.split('"target=')[1].split('"')[0] for v in out[1::2]]

def check_common(out):
    assert out[0::2] == ["--mount"] * (len(out) // 2), out
    t = targets(out)
    # Never a whole user folder unless asked, never the socket, never tmpfs.
    assert "/var/run/docker.sock" not in t and "/scratch" not in t, t
    assert out[:len(KEEP)] == KEEP, out

run = OUT + "/run_1"
RUN = spec("bind", "/home/u/proj/bomlens-output/run_1", run, False)

# The build container the web UI starts for a source scan (build=True): of
# the other mounts only the build settings and caches, each as it is; not
# the guard-state folder, the Trivy cache, the CA bundle or a registry login.
current[0] = rows(extra=[("bind", "", "/home/u/.m2/settings.xml", "/bomlens-settings/m2/settings.xml", False),
                         ("bind", "", "/home/u/.gradle/caches", "/bomlens-user-cache/gradle", False),
                         ("bind", "", "/home/u/cache/m2", "/tmp/sbomhome/.m2", True),
                         ("bind", "", "/home/u/reg.json", "/bomlens-settings/registry/config.json", False)])
out = smounts("cid", [(SRC + "/proj", False), (run, False)], build=True)
assert out is not None, out
bt = targets(out)
assert bt[:3] == ["/bomlens-settings/m2/settings.xml", "/bomlens-user-cache/gradle", "/tmp/sbomhome/.m2"], bt
assert out[1] == spec("bind", "/home/u/.m2/settings.xml", "/bomlens-settings/m2/settings.xml", True), out
assert out[5] == spec("bind", "/home/u/cache/m2", "/tmp/sbomhome/.m2", False), out
assert not {"/bomlens-state", "/trivy-cache", "/bomlens-ca/extra.pem", "/bomlens-settings/registry/config.json",
            "/var/run/docker.sock"} & set(bt), bt
assert SRC + "/proj" in bt and run in bt and SRC not in bt, bt
current[0] = rows()

# Firmware, binary and received-SBOM uploads: the run folder writable, the
# upload's own token folder read-only, nothing else of the start folder, the
# results folder or the added folder.
up = OUT + "/.uploads/tok/fw.bin"
out = smounts("cid", [(run, False), (server._sibling_input_folder(up), True)])
check_common(out)
assert out[len(KEEP):] == ["--mount", RUN, "--mount",
                           spec("bind", "/home/u/proj/bomlens-output/.uploads/tok", OUT + "/.uploads/tok", True)], out
assert SRC not in targets(out) and OUT not in targets(out) and TGT + "/mounted" not in targets(out)

# AI model and image scans: the run folder only.
out = smounts("cid", [(run, False)])
assert out[len(KEEP):] == ["--mount", RUN], out

# Deep CVE on the whole start folder: that mount as it is, writable.
out = smounts("cid", [(run, False), (SRC, False)])
assert out[len(KEEP):] == ["--mount", spec("bind", "/home/u/proj", SRC, False), "--mount", RUN], out
# A picked sub-folder of the start folder: that folder only, in its mount's mode.
out = smounts("cid", [(run, False), (SRC + "/proj", False)])
assert out[len(KEEP):] == ["--mount", spec("bind", "/home/u/proj/proj", SRC + "/proj", False),
                           "--mount", RUN], out
# A path with a comma is one quoted field.
out = smounts("cid", [(run, False), (SRC + "/a,b", False)])
assert spec("bind", "/home/u/proj/a,b", SRC + "/a,b", False) in out, out
# A writable copy of a picked folder (.srccopy) and a git clone, both in the
# results folder.
cp = OUT + "/.srccopy/srccopy-0123456789abcdef"
out = smounts("cid", [(run, False), (cp, False)])
assert out[len(KEEP):] == ["--mount", RUN, "--mount",
                           spec("bind", "/home/u/proj/bomlens-output/.srccopy/srccopy-0123456789abcdef", cp, False)], out
out = smounts("cid", [(run, False), (OUT + "/.uploads/clone/repo", False)])
assert spec("bind", "/home/u/proj/bomlens-output/.uploads/clone/repo", OUT + "/.uploads/clone/repo", False) in out, out
# A root file system folder is read-only even when its mount is not.
out = smounts("cid", [(run, False), (SRC + "/rootfs", True)])
assert spec("bind", "/home/u/proj/rootfs", SRC + "/rootfs", True) in out, out
out = smounts("cid", [(run, False), (SRC, True)])
assert out[len(KEEP):len(KEEP) + 2] == ["--mount", spec("bind", "/home/u/proj", SRC, True)], out
# An added folder is read-only (its mount is), whole or a sub-folder, and a
# Yocto document's folder (the archive sits beside it) is given read-only.
out = smounts("cid", [(run, False), (TGT + "/mounted", False)])
assert spec("bind", "/mnt/fw-tree", TGT + "/mounted", True) in out, out
doc = TGT + "/mounted/build/tmp/deploy/spdx/core-image.spdx.json"
out = smounts("cid", [(run, False), (server._sibling_input_folder(doc), True)])
assert spec("bind", "/mnt/fw-tree/build/tmp/deploy/spdx", os.path.dirname(doc), True) in out, out
# The SPDX export: the same run folder asked writable and read-only stays
# one writable mount.
out = smounts("cid", [(run, False), (run, True)])
assert out[len(KEEP):] == ["--mount", RUN], out

# Electron and bomlens-ui.bat: the start folder and the results folder are the
# same host folder, a Windows path as Docker Desktop names it. Each path is
# bound from the mount it is under.
current[0] = rows(src_host="C:\\Users\\me\\work", out_host="C:\\Users\\me\\work")
out = smounts("cid", [(run, False), (SRC + "/proj", False)])
assert spec("bind", "C:\\Users\\me\\work/proj", SRC + "/proj", False) in out, out
assert spec("bind", "C:\\Users\\me\\work/run_1", run, False) in out, out
assert SRC not in targets(out) and OUT not in targets(out), out
current[0] = rows()

# A mount inside an asked folder is part of it; one elsewhere in a user
# folder is not given.
current[0] = rows(extra=[("bind", "", "/home/u/vendor", SRC + "/proj/vendor", True),
                         ("bind", "", "/home/u/other", OUT + "/.uploads/clone", True)])
out = smounts("cid", [(run, False), (SRC + "/proj", True)])
assert spec("bind", "/home/u/vendor", SRC + "/proj/vendor", True) in out, out
assert OUT + "/.uploads/clone" not in targets(out), out
current[0] = rows()

# The guard-state folder: left out of every sibling but the one that asks for
# it (a source scan in the deep CVE image), which gets its run-records folder
# read-only over it, so no scan container can write the record of a run's mode.
assert "/bomlens-state" not in targets(smounts("cid", [(run, False)]))
assert not any(t.startswith("/bomlens-state") for t in targets(smounts("cid", [(run, False), (SRC, False)])))
out = smounts("cid", [(run, False), (SRC, False)], guard_state=True)
assert out[:4] == ["--mount", spec("bind", "/home/u/.local/state/bomlens/scan-guard", "/bomlens-state", False),
                   "--mount", spec("bind", "/home/u/.local/state/bomlens/scan-guard/run-records",
                                   "/bomlens-state/run-records", True)], out
current[0] = [r if r[3] != "/bomlens-state" else ("volume", "gvol", "/var/lib/x", "/bomlens-state", True)
              for r in rows()]
assert smounts("cid", [(run, False)]) is not None
assert smounts("cid", [(run, False)], guard_state=True) is None
current[0] = rows()

# Refusals: a link anywhere below the mount (out of it, or within it), a path
# outside the user folders that leads into one, a part of a volume, a relative
# path, a . or .. part, a double quote or a line break, a missing folder.
for bad in (SRC + "/link-out", SRC + "/link-in", M + "/outside-link", "proj",
            SRC + "/./proj", SRC + "/proj/../rootfs", SRC + "//proj", SRC + '/q"x',
            SRC + "/n\nx", SRC + "/missing"):
    assert smounts("cid", [(run, False), (bad, False)]) is None, bad
current[0] = rows(out_kind="volume", out_host="/var/lib/docker/volumes/outvol/_data")
assert smounts("cid", [(run, False)]) is None
out = smounts("cid", [(OUT, False)])
assert spec("volume", "outvol", OUT, False) in out, out
current[0] = rows(extra=[("bind", "", '/home/u/q"x', "/extra", True)])
assert smounts("cid", [(run, False)]) is None
# The reason names the container path, never the host path.
_why = []
assert smounts("cid", [(run, False)], _why) is None
assert _why == ["a mounted path contains a double quote or line break: /extra"], _why
current[0] = rows(extra=[("bind", "", "/home/u/settings.xml", '/bomlens-settings/q"settings.xml', True)])
_why = []
assert smounts("cid", [(run, False)], _why) is None
assert _why == ['a mounted path contains a double quote or line break: /bomlens-settings/q"settings.xml'], _why
current[0] = rows()
for _bad, _reason in ((SRC + "/link-in", "the path is reached through a link"),
                      (SRC + "/missing", "the folder does not exist"),
                      (SRC + "/proj/../rootfs", "the path has a . or .. or empty part")):
    _why = []
    assert smounts("cid", [(run, False), (_bad, False)], _why) is None
    assert _why == ["%s: %s" % (_reason, _bad)], _why
current[0] = rows(out_kind="volume", out_host="/var/lib/docker/volumes/outvol/_data")
_why = []
assert smounts("cid", [(run, False)], _why) is None
assert _why == ["the path lies inside a Docker volume: %s" % run], _why
# The results folder in this container's own layer (no mount at all): the
# sibling could not see it, so nothing is started. A path on another mount
# (the guard-state folder here) comes with that mount.
current[0] = [r for r in rows() if r[3] != OUT]
_why = []
assert smounts("cid", [(run, False)], _why) is None
assert _why == ["the folder is not on a mount that can be given to the scan container "
                "(mount it from the host): %s" % run], _why
current[0] = rows()
current[0] = rows(extra=[("bind", "", "/home/u/st", M + "/state", True)])
assert smounts("cid", [(run, False), (M + "/state", True)]) is not None
current[0] = rows()

# run_sibling_scan and the SPDX export with these mounts: the narrowed list
# replaces --volumes-from, the socket rule is unchanged, and a link-steered
# input stops the sibling before docker run.
captured = {}
def fake_stream(args, on_log, **kw):
    captured["args"] = args
    return 0
server._stream_cmd = fake_stream
server._sibling_image_present = lambda image: True
server.refresh_sibling_image_quietly = lambda *a, **k: None
server._self_container_id = lambda: "selfcid000000"
rc = server.run_sibling_scan("ghcr.io/sktelecom/bomlens-firmware:1.5.0", "FIRMWARE", run,
                             lambda ln: None, upload_file=up)
a = captured["args"]
assert rc == 0 and "--volumes-from" not in a, a
assert spec("bind", "/home/u/proj/bomlens-output/.uploads/tok", OUT + "/.uploads/tok", True) in a, a
assert RUN in a and "type=bind,source=/dev/null,target=/var/run/docker.sock" in a, a
assert not any(x.endswith('"target=%s"' % SRC) or x.endswith('"target=%s"' % OUT) for x in a), a
captured.clear()
rc = server.run_sibling_scan("ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "SOURCE", run,
                             lambda ln: None, source_root=SRC + "/proj")
a = captured["args"]
assert rc == 0 and spec("bind", "/home/u/proj/proj", SRC + "/proj", False) in a, a
assert a[a.index("/var/run/docker.sock:/var/run/docker.sock") - 1] == "-v", a
captured.clear()
logs = []
rc = server.run_sibling_scan("ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "ROOTFS", run,
                             logs.append, target_dir=SRC + "/link-in")
assert rc == -1 and "args" not in captured, (rc, captured)
assert any("[ERROR] could not limit the rootfs container" in ln for ln in logs), logs
assert any(ln.endswith("is not started: the path is reached through a link: %s." % (SRC + "/link-in"))
           for ln in logs), logs
# Any mount of this container that cannot be given again stops every
# sibling, and the log names it by its container path.
current[0] = rows(extra=[("bind", "", '/home/u/my"settings.xml', '/bomlens-settings/"settings.xml', False)])
captured.clear()
logs = []
rc = server.run_sibling_scan("ghcr.io/sktelecom/bomlens-firmware:1.5.0", "FIRMWARE", run,
                             logs.append, upload_file=up)
assert rc == -1 and "args" not in captured, (rc, captured)
assert any(ln.endswith('a mounted path contains a double quote or line break: /bomlens-settings/"settings.xml.')
           for ln in logs), logs
assert not any("/home/u/" in ln for ln in logs), logs
current[0] = rows()
server.docker_cli_present = lambda: True
server.docker_capable = lambda: True
server.spdx_convert_capable = lambda: False
server.SCANNER_IMAGE = "ghcr.io/sktelecom/bomlens:1.19.7"
captured.clear()
rc = server.convert_bom_to_spdx(run + "/p_1_bom.json", run + "/p_1_bom.spdx.json", False, lambda ln: None)
a = captured["args"]
assert rc == 0 and "--volumes-from" not in a and RUN in a, a
assert not any(spec("bind", "/home/u/proj/bomlens-output/run_1", run, True) == x for x in a), a
current[0] = rows(extra=[("volume", 'v"x', "/var/lib/docker/volumes/v/_data", "/cache2", True)])
captured.clear()
logs = []
assert server.convert_bom_to_spdx(run + "/p_1_bom.json", run + "/p_1_bom.spdx.json", False, logs.append) == -1
assert "args" not in captured, captured
assert any(ln.endswith("so the export is not run: a mounted path contains a double quote or line break: /cache2.")
           for ln in logs), logs
current[0] = rows()

# The options of each mount are given again: a volume's sub-folder (never the
# whole volume), bind propagation on a kept mount and on a folder bound from
# a user mount, a bind that leaves out the mounts below it, a no-copy volume.
def orow(kind, name, src, dst, rw, **o):
    return (kind, name, src, dst, rw, dict(NOOPTS, **o))
current[0] = [orow("bind", "", "/home/u/proj", SRC, True, propagation="rslave", nonrecursive=True),
              orow("bind", "", "/home/u/proj/bomlens-output", OUT, True),
              orow("volume", "shared", "/var/lib/docker/volumes/shared/_data", "/trivy-cache", True,
                   subpath="trivy/db", nocopy=True),
              orow("volume", "tg", "/var/lib/docker/volumes/tg/_data", TGT + "/mounted", False, subpath="fw")]
out = smounts("cid", [(run, False), (SRC + "/proj", True)])
assert 'type=volume,"source=shared","target=/trivy-cache","volume-subpath=trivy/db",volume-nocopy' in out, out
assert ('type=bind,"source=/home/u/proj/proj","target=%s/proj",readonly,bind-propagation=rslave,'
        'bind-recursive=disabled' % SRC) in out, out
assert all("volume-subpath" in x for x in out if x.startswith("type=volume")), out
# A whole volume scanned keeps its sub-folder; an odd sub-folder is refused.
out = smounts("cid", [(run, False), (TGT + "/mounted", True)])
assert 'type=volume,"source=tg","target=%s/mounted",readonly,"volume-subpath=fw"' % TGT in out, out
current[0][3] = orow("volume", "tg", "", TGT + "/mounted", False, subpath='f"w')
assert smounts("cid", [(run, False), (TGT + "/mounted", True)]) is None
current[0][2] = orow("volume", "shared", "", "/trivy-cache", True, subpath="a\nb")
assert smounts("cid", [(run, False)]) is None
# A read-only bind whose mounts below stay writable keeps that when it is
# given again, not when the sibling asks for it read-only; one made read-only
# by force keeps it, with the rprivate propagation the option needs.
current[0] = [orow("bind", "", "/home/u/proj", SRC, False, ro_nonrecursive=True),
              orow("bind", "", "/home/u/proj/bomlens-output", OUT, True),
              orow("bind", "", "/home/u/ro", "/bomlens-ro", False, ro_nonrecursive=True),
              orow("bind", "", "/home/u/rf", "/bomlens-rf", False, ro_force=True, propagation="rslave")]
out = smounts("cid", [(run, False), (SRC + "/proj", False), (SRC + "/rootfs", True)])
assert 'type=bind,"source=/home/u/ro","target=/bomlens-ro",readonly,bind-recursive=writable' in out, out
assert 'type=bind,"source=/home/u/rf","target=/bomlens-rf",readonly,bind-propagation=rprivate,bind-recursive=readonly' in out, out
assert 'type=bind,"source=/home/u/proj/proj","target=%s/proj",readonly,bind-recursive=writable' % SRC in out, out
assert 'type=bind,"source=/home/u/proj/rootfs","target=%s/rootfs",readonly' % SRC in out, out
assert spec("bind", "/home/u/x", "/x", False, {"ro_nonrecursive": True, "ro_force": True}) == 'type=bind,"source=/home/u/x","target=/x"'
current[0] = rows()
# SELinux: a mount made with a private label (Z) runs the sibling at this
# container's level; a shared one (z) needs nothing.
current[0] = [orow("bind", "", "/home/u/proj", SRC, True, relabel="z"),
              orow("bind", "", "/home/u/proj/bomlens-output", OUT, True, relabel="Z", level="s0:c5,c9")]
out = smounts("cid", [(run, False)])
assert out[-2:] == ["--security-opt", "label=level:s0:c5,c9"], out
current[0][1] = orow("bind", "", "/home/u/proj/bomlens-output", OUT, True, relabel="z")
assert "--security-opt" not in smounts("cid", [(run, False)])
current[0] = rows()

# Each folder of the user's the sibling is given is named with the device and
# inode seen here: a folder bound from a user mount (reached without a link)
# and a whole user mount. The tool's own mounts are not.
out = smounts("cid", [(run, False), (SRC, True), (server._sibling_input_folder(up), True)])
_st = lambda p: (os.stat(p).st_dev, os.stat(p).st_ino)
_ck = lambda p: (p,) + _st(p) + ("strict",)
assert sorted(out.checks) == sorted([_ck(SRC), _ck(run), _ck(OUT + "/.uploads/tok")]), out.checks
# The folders and files checked are held open until the list is closed.
assert len(out.fds) == 3 and all(os.fstat(fd) for fd in out.fds), out.fds
_fdn = lambda: len(os.listdir("/proc/self/fd"))
_n = _fdn()
out.close()
assert out.fds == [] and _fdn() == _n - 3, (_n, _fdn())
assert server._path_identity(SRC, "proj") == _st(SRC + "/proj")
assert server._path_identity(SRC, "link-in") is None and server._path_identity(M, "src/link-in/vendor") is None
assert server._path_identity(OUT, ".uploads/tok/fw.bin") is None
assert server._path_identity(OUT, ".uploads/tok/fw.bin", want_dir=False) == _st(up)
_fwhy = []
_fm = server._sibling_file_mount("cid", up, _fwhy)
assert _fwhy == [] and _fm.checks == [_ck(up)] and len(_fm.fds) == 1, (_fwhy, _fm)
_fm.close()
# A folder on a shared file system (FUSE, 9p, virtiofs, Docker Desktop's
# file sharing) is checked in warn mode; the longest mount point decides.
_mi = os.path.join(M, "mountinfo")
with open(_mi, "w") as fh:
    fh.write("1 0 0:1 / / rw - overlay overlay rw\n")
    fh.write("2 1 0:2 / %s rw - fuse.grpcfuse grpcfuse rw\n" % SRC)
    fh.write("3 1 0:3 / %s rw - ext4 /dev/sda1 rw\n" % OUT)
    fh.write("4 1 0:4 / %s rw - 9p drvfs rw\n" % (OUT + "/.uploads").replace(" ", "\\040"))
    fh.write("5 1 0:5 / /media/usb rw - vfat /dev/sdb1 rw\n")
_real_mi = server._PROC_MOUNTINFO
server._PROC_MOUNTINFO = _mi
try:
    assert server._mount_check(SRC + "/proj", (1, 2)) == (SRC + "/proj", 1, 2, "warn")
    assert server._mount_check(run, (1, 2))[3] == "strict"
    assert server._mount_check(OUT + "/.uploads/tok", (1, 2))[3] == "warn"
    assert server._mount_check("/etc", (1, 2))[3] == "strict"
    # FAT gives new inode numbers when an inode is reloaded: warn mode.
    assert server._mount_check("/media/usb/proj", (1, 2))[3] == "warn"
finally:
    server._PROC_MOUNTINFO = _real_mi
# TRIVY_CACHE_DIR=/ (or empty) names no tool mount.
for _v in ("/", "", "//"):
    os.environ["TRIVY_CACHE_DIR"] = _v
    assert not server._tool_mount("/data") and server._tool_mount("/trivy-cache"), _v
os.environ.pop("TRIVY_CACHE_DIR")

# _sibling_entry: with checks, the entry point runs after them in /bin/sh;
# without, the docker run ends as before.
assert server._sibling_entry([], "img", "/usr/local/bin/run-scan") == ["--entrypoint", "/usr/local/bin/run-scan", "img"]
_e = server._sibling_entry([_ck(run)], "img", "bash", ["/x.sh"])
assert _e[:4] == ["-e", "BOMLENS_MOUNT_CHECKS=1", "-e", "BOMLENS_MOUNT_CHECK_1=%d:%d:strict:%s" % (_st(run) + (run,))], _e
assert _e[4:8] == ["--entrypoint", "/bin/sh", "img", "-c"] and _e[9:] == ["bomlens-mount-check", "bash", "/x.sh"], _e
assert "\n" not in _e[8], _e

# The check itself, run as the sibling runs it: the folders as checked pass
# and the entry point runs; a folder swapped for a link after the check (the
# engine would follow it) stops the container before it.
import shutil
import subprocess
def run_check(checks, extra_env=None, sh="sh"):
    e = server._sibling_entry(checks, "img", "echo", ["entry-ran"])
    env = {k: v for k, v in os.environ.items() if not k.startswith("BOMLENS_MOUNT_CHECK")}
    for i, x in enumerate(e):
        if x == "-e" and i + 1 < len(e):
            k, v = e[i + 1].split("=", 1)
            env[k] = v
    env.update(extra_env or {})
    return subprocess.run([sh, "-c", server._MOUNT_CHECK_SH + '; exec "$@"', "bomlens-mount-check", shutil.which("echo"), "entry-ran"],
                          capture_output=True, text=True, env=env)
out = smounts("cid", [(run, False), (SRC + "/proj", True)])
_r = run_check(out.checks)
assert _r.returncode == 0 and _r.stdout == "entry-ran\n", _r
os.rename(SRC + "/proj", SRC + "/proj.moved")
os.symlink(M + "/elsewhere", SRC + "/proj")
try:
    _r = run_check(out.checks)
    assert _r.returncode == 1 and _r.stdout == "" and (
        "[ERROR] %s in this container is not the folder the scan was set up with, so the container stops. "
        "Start the scan again. If the folder was moved or replaced on the host, restart the web UI first."
        % (SRC + "/proj")) in _r.stderr, _r
    # On a shared file system the same mismatch warns and the entry point runs.
    _r = run_check([c[:3] + ("warn",) for c in out.checks])
    assert _r.returncode == 0 and _r.stdout == "entry-ran\n" and (
        "[WARN] %s could not be confirmed as the folder the scan was set up with" % (SRC + "/proj")) in _r.stderr, _r
    # An image with sh but no stat command skips the checks with a warning.
    _nostat = os.path.join(M, "nostat")
    os.makedirs(_nostat, exist_ok=True)
    _r = run_check(out.checks, {"PATH": _nostat}, sh=shutil.which("sh"))
    assert _r.returncode == 0 and _r.stdout == "entry-ran\n" and "[WARN] this image has no stat command" in _r.stderr, _r
finally:
    os.remove(SRC + "/proj")
    os.rename(SRC + "/proj.moved", SRC + "/proj")
# A missing entry stops it too; a count that is not a number checks nothing.
_r = run_check(out.checks, {"BOMLENS_MOUNT_CHECKS": "3"})
assert _r.returncode == 1, _r
_r = run_check([], {"BOMLENS_MOUNT_CHECKS": "x", "BOMLENS_MOUNT_CHECK_1": "1:2:/nope"})
assert _r.returncode == 0, _r

# run_sibling_scan and the SPDX export end with the checked entry point.
captured.clear()
rc = server.run_sibling_scan("ghcr.io/sktelecom/bomlens-firmware:1.5.0", "FIRMWARE", run,
                             lambda ln: None, upload_file=up)
a = captured["args"]
_i = a.index("--entrypoint")
assert rc == 0 and a[_i:_i + 3] == ["--entrypoint", "/bin/sh", "ghcr.io/sktelecom/bomlens-firmware:1.5.0"], a
assert a[-3:] == [server._MOUNT_CHECK_SH + '; exec "$@"', "bomlens-mount-check", "/usr/local/bin/run-scan"], a[-3:]
assert "BOMLENS_MOUNT_CHECKS=2" in a and "BOMLENS_MOUNT_CHECK_1=%d:%d:strict:%s" % (_st(run) + (run,)) in a, a
assert a[a.index("-w") + 1] == run, a
# The checked folders stay open while docker run runs, and are closed after.
_during = []
server._stream_cmd = lambda args, on_log, **kw: (_during.append(_fdn()), 0)[1]
_before = _fdn()
assert server.run_sibling_scan("ghcr.io/sktelecom/bomlens-firmware:1.5.0", "FIRMWARE", run,
                               lambda ln: None, upload_file=up) == 0
assert _during == [_before + 2] and _fdn() == _before, (_before, _during, _fdn())
server._stream_cmd = fake_stream
captured.clear()
rc = server.convert_bom_to_spdx(run + "/p_1_bom.json", run + "/p_1_bom.spdx.json", False, lambda ln: None)
a = captured["args"]
_i = a.index("--entrypoint")
assert rc == 0 and a[_i:_i + 4] == ["--entrypoint", "/bin/sh", "ghcr.io/sktelecom/bomlens:1.19.7", "-c"], a
assert a[_i + 5:_i + 8] == ["bomlens-mount-check", "bash", "/usr/local/lib/sbom/convert-to-spdx.sh"], a
assert a[-2:] == [run + "/p_1_bom.json", run + "/p_1_bom.spdx.json"], a

# SBOM_UI_SCAN_ROOTS=/ (every folder scannable): the tool's own mounts (the
# state folder, the Trivy cache, the CA bundle, a package cache) are still
# given as they are; another mount is a folder of the user's and is left out
# unless asked.
_roots = server.EXTRA_SCAN_ROOTS
server.EXTRA_SCAN_ROOTS = [{"path": "/", "hostPath": "/"}]
try:
    current[0] = rows(extra=[("bind", "", "/home/u/data", M + "/state", True),
                             ("bind", "", "/home/u/m2", "/tmp/sbomhome/.m2", True)])
    out = smounts("cid", [(run, False)])
    assert out[:len(KEEP)] == KEEP, out
    assert spec("bind", "/home/u/m2", "/tmp/sbomhome/.m2", False) in out, out
    assert M + "/state" not in targets(out), out
    assert server._tool_mount("/bomlens-settings/settings.xml") and server._tool_mount("/trivy-cache")
    assert not server._tool_mount("/data") and not server._tool_mount("/bomlens")
finally:
    server.EXTRA_SCAN_ROOTS = _roots
current[0] = rows()
print("ok")
PY
then
    pass "sibling containers get only their input (read-only where only read) and run folder; links, volumes and odd paths are refused"
else
    fail "sibling mount narrowing failed (see assertion above)"
fi

echo "== scan-stream log/error cleanup: ANSI stripped, git failures classified =="
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

# A colored notice (cdxgen and friends) must reach on_log with the CSI
# sequences gone, not just the ESC byte: this codebase saw a real case where
# only the ESC byte was dropped upstream, leaving literal "[1;35m...[0m".
logs = []
server._emit_or_log("\x1b[1;35mNotice: something\x1b[0m", logs.append)
assert logs == ["Notice: something"], logs
server._emit_or_log("plain line, no color", logs.append)
assert logs[-1] == "plain line, no color", logs

# git failure classification: only the two patterns this codebase has actually
# confirmed (missing/private repo, network) get a key; anything else is None,
# and the caller then falls back to showing the raw text unclassified.
assert server._classify_git_failure(
    "fatal: could not read Username for 'https://github.com': terminal prompts disabled"
) == "run.errorGitNotFoundOrPrivate"
assert server._classify_git_failure(
    "remote: Repository not found."
) == "run.errorGitNotFoundOrPrivate"
assert server._classify_git_failure(
    "fatal: unable to access '...': Could not resolve host: github.com"
) == "run.errorGitNetwork"
assert server._classify_git_failure("fatal: some other git error entirely") is None
assert server._classify_git_failure("") is None
assert server._classify_git_failure(None) is None
PY
then
    pass "ANSI stripped from scan log lines, git failures classified into i18n keys"
else
    fail "scan-stream log/error cleanup failed (see assertion above)"
fi

echo "== safe_extract_zip rejects members that are unsafe once bind-mounted onto Windows =="
# safe_extract_zip already rejected zip-slip (absolute/../ paths). It did NOT
# reject a member name containing a character Windows forbids in a path
# (backslash, colon, ...) -- on Linux those are just odd-looking literal
# filename characters, not separators, so "..\\evil.txt" extracted harmlessly
# INSIDE the destination directory. Verified end to end in this session on a
# real Windows host with Docker Desktop file sharing: those characters get
# silently DROPPED once the tree reaches the Windows side, so two differently
# -named members can collide onto the same Windows filename -- and instead of
# a clean overwrite, the host-visible file ends up holding both members'
# content appended together, silently, with no error anywhere. Must now fail
# closed at extraction time instead.
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os, zipfile, tempfile
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

def build_zip(path, members):
    with zipfile.ZipFile(path, "w") as z:
        for name, content in members.items():
            zi = zipfile.ZipInfo(name)  # bypasses writestr's own os.sep-based rewrite
            z.writestr(zi, content)

with tempfile.TemporaryDirectory() as tmp:
    # Windows-illegal characters embedded in an otherwise-plausible member name.
    hostile = os.path.join(tmp, "hostile.zip")
    build_zip(hostile, {
        "normal.txt": "ok",
        "..\\..\\evil-backslash.txt": "x",
    })
    dest = os.path.join(tmp, "dest1"); os.makedirs(dest)
    try:
        server.safe_extract_zip(hostile, dest)
        raise AssertionError("expected ValueError for a backslash-containing member name")
    except ValueError as e:
        assert "not Windows-safe" in str(e), e

    colon = os.path.join(tmp, "colon.zip")
    build_zip(colon, {"a:b.txt": "x"})
    dest2 = os.path.join(tmp, "dest2"); os.makedirs(dest2)
    try:
        server.safe_extract_zip(colon, dest2)
        raise AssertionError("expected ValueError for a colon-containing member name")
    except ValueError as e:
        assert "not Windows-safe" in str(e), e

    # A normal archive must still extract without complaint (no regression).
    clean = os.path.join(tmp, "clean.zip")
    build_zip(clean, {"package.json": "{}", "src/index.js": "1"})
    dest3 = os.path.join(tmp, "dest3"); os.makedirs(dest3)
    server.safe_extract_zip(clean, dest3)  # raises on failure
    assert os.path.isfile(os.path.join(dest3, "package.json"))
    assert os.path.isfile(os.path.join(dest3, "src", "index.js"))
PY
then
    pass "safe_extract_zip rejects Windows-illegal member names, still extracts clean archives"
else
    fail "safe_extract_zip Windows-safety check failed (see assertion above)"
fi

echo "== a wrapping folder that is a link is not taken as the scan root =="
# scan_root_of descends into a single wrapping folder of an extracted archive or
# a clone. A link there (a repository whose only entry is x -> /some/folder)
# would make the scan path lead out of the tree, so it is not descended into,
# and unsafe_top_level_link names such a link at the top of a clone.
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os, tempfile
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

with tempfile.TemporaryDirectory() as tmp:
    outside = os.path.join(tmp, "outside"); os.makedirs(outside)
    linked = os.path.join(tmp, "linked"); os.makedirs(linked)
    os.symlink(outside, os.path.join(linked, "x"))
    assert server.scan_root_of(linked) == linked, server.scan_root_of(linked)
    # The link is the tree's only entry: it would be the scan root.
    assert server.unsafe_top_level_link(linked) == "x"
    rel = os.path.join(tmp, "rel"); os.makedirs(rel)
    os.symlink("../outside", os.path.join(rel, "up"))
    assert server.unsafe_top_level_link(rel) == "up"
    # Beside real files, a link out of the tree is named but not refused.
    beside = os.path.join(tmp, "beside"); os.makedirs(beside)
    open(os.path.join(beside, "README.md"), "w").close()
    os.symlink("/etc/app/conf", os.path.join(beside, "config"))
    assert server.unsafe_top_level_link(beside) is None
    assert server.unsafe_top_level_links(beside) == ["config"]
    wrapped = os.path.join(tmp, "wrapped"); os.makedirs(os.path.join(wrapped, "proj"))
    assert server.scan_root_of(wrapped) == os.path.join(wrapped, "proj")
    inner = os.path.join(tmp, "inner"); os.makedirs(os.path.join(inner, "src"))
    os.symlink("src", os.path.join(inner, "lib"))
    assert server.unsafe_top_level_link(inner) is None
    assert server.unsafe_top_level_links(inner) == []
    assert server.unsafe_top_level_link(wrapped) is None
PY
then
    pass "scan_root_of does not descend into a linked wrapping folder; a sole link out of a clone is refused, one beside files only named"
else
    fail "linked wrapping folder or top-level link check (see assertion above)"
fi

echo "== a per-feature image can be pulled ahead of time, with progress =="

# Firmware/AI/deep-CVE each live in their own image, pulled on the feature's first
# use. That used to be a multi-minute stall in the middle of a scan with only raw
# `docker pull` lines to show. The tests below hold the contract the UI reads.
if python3 - "$SERVER" <<'PULLPY'
import importlib.util, pathlib, sys
spec = importlib.util.spec_from_file_location("server", sys.argv[1])
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)

# A request names a feature, never an image reference. The reference comes from
# the server's own environment, so no request can make the daemon pull something
# else. `scanner` is not a key: every published image carries syft, so the SPDX
# fallback never runs and UI for it could not be exercised.
keys = set(server._pullable_images())
assert keys == {"firmware", "aibom", "deep-cve"}, keys
assert server._pullable_images()["firmware"] == server.FIRMWARE_IMAGE

# Layer counting, read from a real non-TTY transcript. A non-TTY `docker pull`
# prints no byte totals and no percentage, so layer counts are the only honest
# unit; the total counts every layer id that appears, because docker omits
# "Pulling fs layer" for a layer it already has.
transcript = (pathlib.Path(sys.argv[1]).parents[2] / "tests" / "fixtures"
              / "docker-pull-nontty.txt").read_text().splitlines()
prog = server.PullProgress()
snaps = [x for x in (prog.feed(line) for line in transcript) if x is not None]
assert snaps, "no progress was reported for a real pull transcript"
final = prog.snapshot()
assert final["total"] > 0 and final["complete"] <= final["total"], final
# feed() reports only on a real change, so a caller can emit one event per change.
assert all(a != b for a, b in zip(snaps, snaps[1:])), snaps
# A line that is not a layer status is not progress; it stays a log line.
assert server.PullProgress().feed("Digest: sha256:abc") is None

# Failure reasons come back as keys the UI translates, and the specific signals
# win over the general ones (a proxy doing TLS interception shows up as x509).
assert server.classify_pull_failure("", "timeout") == "timeout"
assert server.classify_pull_failure("no space left on device") == "disk"
assert server.classify_pull_failure("dial tcp: lookup ghcr.io") == "dns"
assert server.classify_pull_failure("x509: certificate signed by unknown authority") == "proxy"
assert server.classify_pull_failure("pull access denied") == "auth"
assert server.classify_pull_failure("something else entirely") == "unknown"

# An invalid reference is refused before it reaches a command line.
logs = []
code, reason = server._pull_image("-v/etc:/etc", logs.append)
assert code == -1 and reason == "unknown", (code, reason)
assert any("invalid image reference" in x for x in logs), logs

# The pull runs through _stream_cmd, and a cancel callback reaches it — closing
# the stream must stop the download rather than run it to the end.
seen = {}
def fake_stream(args, on_log, on_progress=None, cancel=None, container=None, env=None):
    seen["args"] = args
    seen["cancel"] = cancel
    for line in ["17a39c0ba978: Pulling fs layer", "17a39c0ba978: Pull complete",
                 "Status: Downloaded newer image"]:
        on_log(line)
    return 0
server._stream_cmd = fake_stream
logs, progs = [], []
code, reason = server._pull_image("ghcr.io/x/y:1", logs.append, on_progress=progs.append,
                                  cancel=lambda: False)
assert code == 0 and reason is None, (code, reason)
assert seen["args"] == ["docker", "pull", "ghcr.io/x/y:1"], seen["args"]
assert seen["cancel"] is not None, "cancel was not forwarded to the pull"
assert progs and progs[-1]["total"] >= 1, progs
# Layer lines went to progress, not to the log; other lines stayed logs.
assert "Status: Downloaded newer image" in logs, logs
assert not any("Pull complete" in x for x in logs), logs
PULLPY
then
    pass "the pull reader counts layers, classifies failures and keeps the image set closed"
else
    fail "per-feature image pull contract failed (see assertion above)"
fi

# The two endpoints the UI calls. Both take a feature key; an unknown key is a
# 400 rather than a pull of something unexpected.
code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/image-status?image=firmware")
if [ "$code" = "200" ]; then
    pass "/image-status answers for a known feature key"
else
    fail "/image-status did not answer for a known key" "got $code"
fi

body=$(curl -s "$BASE/image-status?image=firmware")
if printf '%s' "$body" | grep -q '"present"'; then
    pass "/image-status reports whether the image is already there"
else
    fail "/image-status has no present field" "$body"
fi

for ep in image-status pull-stream; do
    code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/$ep?image=scanner")
    if [ "$code" = "400" ]; then
        pass "/$ep refuses a key that is not in the set"
    else
        fail "/$ep accepted an out-of-set key" "got $code"
    fi
    code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/$ep?image=ghcr.io/evil/x:1")
    if [ "$code" = "400" ]; then
        pass "/$ep refuses a raw image reference"
    else
        fail "/$ep accepted a raw image reference" "got $code"
    fi
done

echo "== path traversal is blocked =="
code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/file?name=../../etc/passwd")
[ "$code" = "404" ] && pass "/file blocks path traversal (404)" || fail "/file traversal returned $code (expected 404)"

echo "== SPDX export is on demand (GET /spdx-export) =="
# SPDX is no longer a pre-scan toggle: the results screen converts the finished
# CycloneDX BOM when the user asks. Bad ids must be refused before any work, a
# scan with no BOM is a 404, and an already-converted scan is idempotent — that
# last one must hold even here, where there is no syft to convert with.
code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/spdx-export?id=../etc")
[ "$code" = "400" ] && pass "/spdx-export rejects a traversal id (400)" || fail "/spdx-export bad id returned $code (expected 400)"
code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/spdx-export?id=no_such_scan")
[ "$code" = "404" ] && pass "/spdx-export 404s a scan with no CycloneDX BOM" || fail "/spdx-export missing scan returned $code (expected 404)"

mkdir -p "$OUT/spdxrun_1.0"
echo '{"bomFormat":"CycloneDX"}' > "$OUT/spdxrun_1.0/spdxrun_1.0_bom.json"
echo '{"spdxVersion":"SPDX-2.3"}' > "$OUT/spdxrun_1.0/spdxrun_1.0_bom.spdx.json"
spdx_body=$(curl -fsS "$BASE/spdx-export?id=spdxrun_1.0" 2>/dev/null)
if echo "$spdx_body" | python3 -c "
import sys, json
d = json.load(sys.stdin)
assert d['name'] == 'spdxrun_1.0_bom.spdx.json', d
# The refreshed listing is what the UI swaps in, so the file must be in it.
assert any(f['name'].endswith('_bom.spdx.json') for f in d['results']), d
" 2>/dev/null; then
    pass "/spdx-export returns the existing SPDX without reconverting"
else
    fail "/spdx-export idempotent case failed" "$spdx_body"
fi

echo '{"@graph":[]}' > "$OUT/spdxrun_1.0/spdxrun_1.0_bom.spdx-3.0.json"
spdx3_body=$(curl -fsS "$BASE/spdx-export?id=spdxrun_1.0&version=3.0.1" 2>/dev/null)
if echo "$spdx3_body" | python3 -c "
import sys, json
d = json.load(sys.stdin)
assert d['name'] == 'spdxrun_1.0_bom.spdx-3.0.json', d
assert any(f['name'] == d['name'] for f in d['results']), d
" 2>/dev/null; then
    pass "/spdx-export?version=3.0.1 returns the software export under its own name"
else
    fail "/spdx-export?version=3.0.1 failed" "$spdx3_body"
fi
code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/spdx-export?id=spdxrun_1.0&version=9")
[ "$code" = "400" ] && pass "/spdx-export rejects an unknown version (400)" || fail "/spdx-export unknown version returned $code"

mkdir -p "$OUT/spdxai_1.0"
echo '{"bomFormat":"CycloneDX"}' > "$OUT/spdxai_1.0/spdxai_1.0_bom.json"
echo '{"source":"ai-model"}' > "$OUT/spdxai_1.0/$(python3 -c 'import sys;sys.path.insert(0,sys.argv[1]);import server;print(server.SCANMETA_NAME)' "$ROOT_DIR/docker/web")"
code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/spdx-export?id=spdxai_1.0&version=3.0.1")
[ "$code" = "400" ] && pass "/spdx-export refuses the software 3.0.1 export for an AI scan (400)" || fail "/spdx-export AI scan returned $code"

echo "== SPDX 3.0.1 AI document and the publisher's declaration =="
# The document is written from the finished CycloneDX BOM plus a declaration the
# UI saves after the scan. A saved declaration is checked against the scan
# first (422 with the reasons when refused), and the document is rebuilt only
# when the BOM or the declaration is newer than it.
FIX3="$ROOT_DIR/tests/fixtures/spdx3"
mkdir -p "$OUT/aidecl_1.0" "$OUT/plain_1.0"
cp "$FIX3/bom-ai-sample.json" "$OUT/aidecl_1.0/aidecl_1.0_bom.json"
echo '{"bomFormat":"CycloneDX","specVersion":"1.7","components":[{"type":"library","name":"x"}]}' > "$OUT/plain_1.0/plain_1.0_bom.json"
code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/spdx3-export?id=../etc")
[ "$code" = "400" ] && pass "/spdx3-export rejects a traversal id (400)" || fail "/spdx3-export bad id returned $code"
code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/spdx3-export?id=no_such_scan")
[ "$code" = "404" ] && pass "/spdx3-export 404s a scan with no BOM" || fail "/spdx3-export missing scan returned $code"
code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/spdx3-export?id=plain_1.0")
[ "$code" = "409" ] && pass "/spdx3-export refuses a scan with no model or dataset (409)" || fail "/spdx3-export non-AI scan returned $code"
code=$(curl -s -o /dev/null -w '%{http_code}' -H "Origin: http://evil.example" "$BASE/spdx3-export?id=aidecl_1.0")
[ "$code" = "403" ] && pass "/spdx3-export checks the Origin (403)" || fail "/spdx3-export cross-site returned $code"
body=$(curl -fsS "$BASE/spdx3-export?id=aidecl_1.0" 2>/dev/null)
if echo "$body" | python3 -c "
import sys, json
d = json.load(sys.stdin)
assert d['name'] == 'aidecl_1.0_bom.spdx3.json', d
names = {f['name'] for f in d['results']}
assert {'aidecl_1.0_bom.spdx3.json', 'aidecl_1.0_spdx3-check.json', 'aidecl_1.0_spdx3-check.md'} <= names, names
assert d['spdx3']['draft'] is True and d['spdx3']['counts']['missingRequired'] > 0, d['spdx3']
" 2>/dev/null; then pass "/spdx3-export writes the document and its check, a draft without a declaration"
else fail "/spdx3-export first write" "$body"; fi
m1=$(python3 -c "import os,sys;print(os.stat(sys.argv[1]).st_mtime_ns)" "$OUT/aidecl_1.0/aidecl_1.0_bom.spdx3.json")
curl -fsS "$BASE/spdx3-export?id=aidecl_1.0" >/dev/null 2>&1
m2=$(python3 -c "import os,sys;print(os.stat(sys.argv[1]).st_mtime_ns)" "$OUT/aidecl_1.0/aidecl_1.0_bom.spdx3.json")
[ "$m1" = "$m2" ] && pass "/spdx3-export does not rebuild an up-to-date document" || fail "/spdx3-export rebuilt without a change"

post_decl() { curl -s -o "${2:-/dev/null}" -w '%{http_code}' -X POST -H "Content-Type: application/json" --data-binary "$1" "$BASE/ai-declaration?id=${3:-aidecl_1.0}"; }
[ "$(post_decl '{}' /dev/null '../../etc')" = "400" ] && pass "/ai-declaration blocks a traversal id (400)" || fail "traversal id on /ai-declaration"
[ "$(post_decl '{"schema":"bomlens-ai-declaration/1","model":{"license":"my own terms"}}' "$WORK/decl-bad.json")" = "422" ] \
    && python3 -c "import json,sys; r=json.load(open(sys.argv[1]))['reasons']; assert any('license' in x for x in r), r" "$WORK/decl-bad.json" 2>/dev/null \
    && pass "/ai-declaration refuses a value it cannot take, with the reason (422)" || fail "bad value on /ai-declaration" "$(cat "$WORK/decl-bad.json" 2>/dev/null)"
[ ! -f "$OUT/aidecl_1.0/aidecl_1.0_ai-declaration.json" ] && pass "a refused declaration is not saved" || fail "a refused declaration was saved"
python3 -c "print('{\"pad\":\"' + 'x' * 1100000 + '\"}')" > "$WORK/big-decl.json"
big=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Content-Type: application/json" --data-binary "@$WORK/big-decl.json" "$BASE/ai-declaration?id=aidecl_1.0")
[ "$big" = "413" ] && pass "/ai-declaration rejects a body over the size cap (413)" || fail "oversized declaration returned $big"
cross=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Origin: http://evil.example" -H "Content-Type: application/json" -d '{}' "$BASE/ai-declaration?id=aidecl_1.0")
[ "$cross" = "403" ] && pass "a cross-site Origin on /ai-declaration is rejected (403)" || fail "cross-site /ai-declaration returned $cross"
code=$(post_decl "$(cat "$FIX3/declaration-complete.json")" "$WORK/decl-ok.json")
if [ "$code" = "200" ] && python3 -c "
import json, sys
d = json.load(open(sys.argv[1]))
assert d['spdx3']['draft'] is False, d['spdx3']
assert any(f['name'] == 'aidecl_1.0_ai-declaration.json' for f in d['results']), d['results']
" "$WORK/decl-ok.json" 2>/dev/null; then pass "/ai-declaration saves a valid declaration and the document is no longer a draft"
else fail "/ai-declaration valid save returned $code" "$(cat "$WORK/decl-ok.json" 2>/dev/null)"; fi
python3 -c "import json,sys; assert json.load(open(sys.argv[1])) == json.load(open(sys.argv[2]))" "$FIX3/declaration-complete.json" "$OUT/aidecl_1.0/aidecl_1.0_ai-declaration.json" 2>/dev/null \
    && pass "the declaration is saved as sent" || fail "the saved declaration differs from the request"
detail=$(curl -fsS "$BASE/scan?id=aidecl_1.0" 2>/dev/null)
echo "$detail" | python3 -c "import json,sys; d=json.load(sys.stdin); assert d['spdx3']['draft'] is False and d['spdx3']['name']=='aidecl_1.0_bom.spdx3.json' and d['spdx3']['upToDate'] is True, d.get('spdx3')" 2>/dev/null \
    && pass "/scan carries the SPDX 3.0.1 summary, up to date after a save" || fail "/scan spdx3 summary" "$(echo "$detail" | head -c 300)"
tpl=$(curl -fsS "$BASE/ai-declaration-template?id=aidecl_1.0" 2>/dev/null)
{ echo "$tpl" | python3 -c "import json,sys; d=json.load(sys.stdin); assert d['name']=='aidecl_1.0_ai-declaration.template.json'" 2>/dev/null \
  && [ -f "$OUT/aidecl_1.0/aidecl_1.0_ai-declaration.template.json" ]; } && pass "/ai-declaration-template writes the empty declaration" || fail "/ai-declaration-template" "$tpl"
map=$(curl -fsS "$BASE/spdx3-map" 2>/dev/null)
echo "$map" | python3 -c "import json,sys; assert json.load(sys.stdin)['schema']=='bomlens-spdx3-ai-map/1'" 2>/dev/null \
    && pass "/spdx3-map serves the field mapping" || fail "/spdx3-map" "$(echo "$map" | head -c 200)"
curl -fsS "$BASE/capabilities" 2>/dev/null | python3 -c "import json,sys; assert json.load(sys.stdin)['spdx3'] is True" 2>/dev/null \
    && pass "/capabilities reports spdx3" || fail "/capabilities spdx3 missing"
# The rest needs the server module itself: a running scan (_scan_active) and an
# image without the converter (LIB_DIR) cannot be set up over HTTP.
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" "$FIX3/declaration-complete.json" "$WORK" <<'PY'
import http.server, os, shutil, sys, threading, urllib.error, urllib.request
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
threading.Thread(target=httpd.serve_forever, daemon=True).start()
base = "http://127.0.0.1:%d" % httpd.server_address[1]
def call(path, body=None):
    req = urllib.request.Request(base + path, data=body, method="POST" if body is not None else "GET",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
decl = os.path.join(os.environ["SBOM_OUTPUT_DIR"], "aidecl_1.0", "aidecl_1.0_ai-declaration.json")
kept = open(decl, "rb").read()
server._scan_active.add("aidecl_1.0")
try:
    body = b'{"schema":"bomlens-ai-declaration/1"}'
    assert call("/ai-declaration?id=aidecl_1.0", body) == 409
    assert open(decl, "rb").read() == kept, "a refused save changed the kept declaration"
    assert call("/spdx3-export?id=aidecl_1.0") == 409
    assert call("/ai-declaration-template?id=aidecl_1.0") == 409
finally:
    server._scan_active.discard("aidecl_1.0")
# An image without the converter: 503, and the capability says so.
empty = os.path.join(sys.argv[3], "emptylib"); os.makedirs(empty, exist_ok=True)
server.LIB_DIR = empty
assert server.spdx3_usable() is False
assert call("/spdx3-export?id=aidecl_1.0") == 503
assert call("/ai-declaration?id=aidecl_1.0", b"{}") == 503
httpd.shutdown()
PY
then pass "a running scan's folder is left alone (409) and an image without the converter answers 503"
else fail "running-scan or no-converter handling"; fi
tmp_left=$(find "$OUT/aidecl_1.0" -name '*.tmp' | head -1)
[ -z "$tmp_left" ] && pass "no temporary file is left after a refused or accepted save" || fail "a temporary file was left in the run folder: $tmp_left"
code=$(curl -s -o /dev/null -w '%{http_code}' -H "Origin: http://evil.example" "$BASE/ai-declaration-template?id=aidecl_1.0")
[ "$code" = "403" ] && pass "/ai-declaration-template checks the Origin (403)" || fail "/ai-declaration-template cross-site returned $code"
code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/ai-declaration-template?id=plain_1.0")
[ "$code" = "409" ] && pass "/ai-declaration-template refuses a scan with no model or dataset (409)" || fail "/ai-declaration-template non-AI returned $code"
mkdir -p "$OUT/broken_1.0"; echo '{not json' > "$OUT/broken_1.0/broken_1.0_bom.json"
code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/spdx3-export?id=broken_1.0")
[ "$code" = "500" ] && pass "a converter fault is a 500, not 'no AI model'" || fail "/spdx3-export broken SBOM returned $code"

# Staleness is by content: a deleted declaration, or one restored with an old
# modification time, still changes the document.
spdx3_state() { curl -fsS "$BASE/spdx3-export?id=aidecl_1.0" 2>/dev/null | python3 -c "import json,sys; d=json.load(sys.stdin)['spdx3']; print(d['draft'], d['declaration']['state'])"; }
cp "$OUT/aidecl_1.0/aidecl_1.0_ai-declaration.json" "$WORK/kept-decl.json"
rm -f "$OUT/aidecl_1.0/aidecl_1.0_ai-declaration.json"
curl -fsS "$BASE/scan?id=aidecl_1.0" 2>/dev/null | python3 -c "import json,sys; assert json.load(sys.stdin)['spdx3']['upToDate'] is False" 2>/dev/null \
    && pass "/scan says the document is behind a declaration changed outside the screens" || fail "upToDate not false after the declaration changed"
[ "$(spdx3_state)" = "True none" ] && pass "deleting the declaration rebuilds the document as a draft" || fail "deleted declaration not noticed: $(spdx3_state)"
cp "$WORK/kept-decl.json" "$OUT/aidecl_1.0/aidecl_1.0_ai-declaration.json"
touch -t 200001010000 "$OUT/aidecl_1.0/aidecl_1.0_ai-declaration.json"
[ "$(spdx3_state)" = "False applied" ] && pass "a declaration restored with an old modification time is applied" || fail "old-mtime declaration ignored: $(spdx3_state)"
# A kept declaration the scan no longer matches: the document is written without
# it, and the refusal keeps being reported on later calls.
python3 -c "
import json, sys
d = json.load(open(sys.argv[1])); d['model']['license'] = 'my own terms'
json.dump(d, open(sys.argv[1], 'w'))" "$OUT/aidecl_1.0/aidecl_1.0_ai-declaration.json"
r1=$(curl -fsS "$BASE/spdx3-export?id=aidecl_1.0" 2>/dev/null)
r2=$(curl -fsS "$BASE/spdx3-export?id=aidecl_1.0" 2>/dev/null)
for r in "$r1" "$r2"; do echo "$r" | python3 -c "
import json, sys
d = json.load(sys.stdin)['spdx3']
assert d['draft'] is True and d['declaration']['state'] == 'refused', d
assert any('license' in x for x in d['declaration']['reasons']), d
"; done 2>/dev/null && pass "a kept declaration that no longer fits is reported refused, on every call" || fail "refusal not reported" "$r2"
# A signature over the earlier document no longer verifies once it changes.
cp "$WORK/kept-decl.json" "$WORK/resave.json"
echo sig > "$OUT/aidecl_1.0/aidecl_1.0_bom.spdx3.json.sig"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Content-Type: application/json" --data-binary "@$WORK/resave.json" "$BASE/ai-declaration?id=aidecl_1.0")
{ [ "$code" = "200" ] && [ ! -f "$OUT/aidecl_1.0/aidecl_1.0_bom.spdx3.json.sig" ]; } \
    && pass "rewriting the document removes the signature made over the earlier one" || fail "stale signature kept (code $code)"
# A declared service (the app or API the model runs in): saved after the scan,
# the CycloneDX SBOM does not have it until the next scan, and the summary says
# so ("pendingScan"); once the SBOM carries the same service it is "applied".
svc_state() { curl -fsS "$BASE/scan?id=aisvc_1.0" 2>/dev/null | python3 -c "import json,sys; print(json.load(sys.stdin)['spdx3']['service']['state'])"; }
mkdir -p "$OUT/aisvc_1.0"; cp "$FIX3/bom-ai-sample.json" "$OUT/aisvc_1.0/aisvc_1.0_bom.json"
curl -fsS "$BASE/spdx3-export?id=aisvc_1.0" >/dev/null 2>&1
[ "$(svc_state)" = "none" ] && pass "the SPDX 3.0.1 summary says no service is declared (service.state none)" || fail "service.state without a service: $(svc_state)"
code=$(post_decl "$(cat "$FIX3/declaration-service.json")" "$WORK/decl-svc.json" aisvc_1.0)
if [ "$code" = "200" ] && python3 -c "
import json, sys
d = json.load(open(sys.argv[1]))['spdx3']
assert d['service'] == {'state': 'pendingScan'}, d
" "$WORK/decl-svc.json" 2>/dev/null; then pass "a service saved after the scan is pendingScan until the next scan"
else fail "service save returned $code" "$(head -c 400 "$WORK/decl-svc.json" 2>/dev/null)"; fi
[ "$(svc_state)" = "pendingScan" ] && pass "/scan carries service.state pendingScan" || fail "/scan service.state: $(svc_state)"
python3 - "$OUT/aisvc_1.0/aisvc_1.0_bom.json" "$OUT/aisvc_1.0/aisvc_1.0_spdx3-check.json" <<'PY'
import json, sys
bom = json.load(open(sys.argv[1]))
digest = json.load(open(sys.argv[2]))["service"]["digest"]
bom["services"] = [{"bom-ref": "service:declared/acme-support-assistant", "name": "Acme Support Assistant",
                    "properties": [{"name": "bomlens:origin", "value": "declared-input"},
                                   {"name": "bomlens:service:kind", "value": "application"},
                                   {"name": "bomlens:service:declarationDigest", "value": digest}]}]
json.dump(bom, open(sys.argv[1], "w"))
PY
curl -fsS "$BASE/spdx3-export?id=aisvc_1.0" >/dev/null 2>&1
[ "$(svc_state)" = "applied" ] && pass "a CycloneDX SBOM carrying the same declared service is applied" || fail "service.state after the SBOM has it: $(svc_state)"
SBOM_OUTPUT_DIR="$OUT" python3 -c "
import json, sys
sys.path.insert(0, sys.argv[1] + '/docker/web')
import server
c = json.load(open(sys.argv[2])); c['service'] = {'state': 'odd'}; json.dump(c, open(sys.argv[2], 'w'))
assert server.spdx3_summary('aisvc_1.0')['service'] == {'state': 'none'}
c.pop('service'); json.dump(c, open(sys.argv[2], 'w'))
assert server.spdx3_summary('aisvc_1.0')['service'] == {'state': 'none'}
" "$ROOT_DIR" "$OUT/aisvc_1.0/aisvc_1.0_spdx3-check.json" 2>/dev/null \
    && pass "an unknown or missing service state reads as none" || fail "service.state not bounded to its values"

# A project named only in Korean gets the prefix "_1.0".
mkdir -p "$OUT/_1.0"; cp "$FIX3/bom-ai-sample.json" "$OUT/_1.0/_1.0_bom.json"
code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/spdx3-export?id=_1.0")
{ [ "$code" = "200" ] && [ -f "$OUT/_1.0/_1.0_bom.spdx3.json" ]; } && pass "a scan whose prefix starts with _ gets its document" || fail "_1.0 export returned $code"

if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

# Both paths cross into an argv, so containment is re-checked even though the
# server derives them itself — a symlinked run folder must not export outside.
assert server.convert_bom_to_spdx("/etc/passwd", server.OUTPUT_DIR + "/x.spdx.json",
                                  False, lambda ln: None) == -1
assert server.convert_bom_to_spdx(server.OUTPUT_DIR + "/x_bom.json", "/tmp/evil.spdx.json",
                                  False, lambda ln: None) == -1

# With no syft here, the work goes to a sibling scanner container. Capture the
# argv: the converter script runs via --entrypoint bash with the two container
# paths (shared by --volumes-from, not a host bind), and --stable rides along
# when the original scan was byte-stable.
captured = {}
def fake_stream(args, on_log, **kw):
    captured["args"] = args
    return 0
server._stream_cmd = fake_stream
server._sibling_image_present = lambda image: True
server._self_container_id = lambda: "selfcid000000"
server.docker_cli_present = lambda: True
server.docker_capable = lambda: True
server.spdx_convert_capable = lambda: False
# Same no-op as the run_sibling_scan dispatch tests above: this section is not
# about the background refresh, so an "already present" scanner image must not
# shell out to a real `docker pull` here.
server.refresh_sibling_image_quietly = lambda *a, **k: None
_spdx_wanted = []
def _fake_spdx_mounts(cid, wanted, why=None, **kw):
    _spdx_wanted.append((cid, list(wanted)))
    return ["--mount", 'type=bind,"source=/h/run","target=%s"' % wanted[0][0]]
server._sibling_scan_mounts = _fake_spdx_mounts

bom = server.OUTPUT_DIR + "/run_1/run_1_bom.json"
spdx = server.OUTPUT_DIR + "/run_1/run_1_bom.spdx.json"
rc = server.convert_bom_to_spdx(bom, spdx, True, lambda ln: None)
args = captured["args"]
assert rc == 0, rc
assert args[:3] == ["docker", "run", "--rm"], args
# The SPDX file's folder writable, the BOM's folder read-only, nothing else
# of the user's folders, and no --volumes-from.
assert "--volumes-from" not in args, args
assert _spdx_wanted[-1] == ("selfcid000000", [(os.path.dirname(spdx), False),
                                              (os.path.dirname(bom), True)]), _spdx_wanted
assert args[args.index('type=bind,"source=/h/run","target=%s"' % os.path.dirname(spdx)) - 1] == "--mount", args
assert "-v" not in args, args              # no host bind mount (breaks on Windows)
assert args[-4:] == ["/usr/local/lib/sbom/convert-to-spdx.sh", bom, spdx, "--stable"], args
# The engine socket path is covered.
assert "type=bind,source=/dev/null,target=/var/run/docker.sock" in args, args
assert args[args.index("type=bind,source=/dev/null,target=/var/run/docker.sock") - 1] == "--mount", args
assert "--entrypoint" in args and args[args.index("--entrypoint") + 1] == "bash", args

# Not byte-stable -> no --stable flag.
captured.clear()
server.convert_bom_to_spdx(bom, spdx, False, lambda ln: None)
assert "--stable" not in captured["args"], captured["args"]

# Mounts that cannot be narrowed: no export container, an error instead.
captured.clear()
server._sibling_scan_mounts = lambda cid, wanted, why=None, **kw: None
_slog = []
assert server.convert_bom_to_spdx(bom, spdx, False, _slog.append) == -1
assert "args" not in captured, captured
assert any(ln.startswith("[ERROR] could not limit the SPDX export container") for ln in _slog), _slog
PY
then
    pass "SPDX conversion guards paths and dispatches a sibling with a safe argv"
else
    fail "SPDX conversion guard failed (see assertion above)"
fi

echo "== rootfs scan-root boundary (safe_scan_dir with extra --mount roots) =="
if SBOM_OUTPUT_DIR="$OUT" SBOM_UI_SCAN_ROOTS="$SCANROOT|/host/mounted" \
   python3 - "$ROOT_DIR" "$SCANROOT" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

root = sys.argv[2]
real_root = os.path.realpath(root)

# The mounted root itself and subfolders inside it are allowed.
assert server.safe_scan_dir(root) == real_root
assert server.safe_scan_dir(root + "/etc") == os.path.join(real_root, "etc")

# Traversal, absolute outside paths and control characters are rejected.
assert server.safe_scan_dir(root + "/../outside") is None
assert server.safe_scan_dir("/etc") is None
assert server.safe_scan_dir("/scan-targets-evil") is None
assert server.safe_scan_dir(root + "/etc\n") is None
assert server.safe_scan_dir("") is None

# A symlink inside the mount pointing outside must not escape the boundary.
link = os.path.join(root, "escape")
if not os.path.lexists(link):
    os.symlink("/etc", link)
assert server.safe_scan_dir(link) is None

# Non-mounted input still resolves relative to /src (classic behavior): with
# no /src on this host it must come back None (rejected), never throw or fall
# through to some other root.
assert server.safe_scan_dir("relative/subdir") is None
assert server.safe_scan_dir("/absolute-under-src") is None
PY
then
    pass "safe_scan_dir allows inside-the-mount paths and blocks escapes"
else
    fail "safe_scan_dir extra-root boundary failed (see assertion above)"
fi

echo "== Yocto build directory detection (parity with scripts/bomlens.sh) =="
# The UI must read a Yocto build directory exactly as the CLI does, or the same
# folder would be analyzed one way from a terminal and another from the browser.
YFIX="$WORK/yocto-fixtures"
mkdir -p "$YFIX"
# The fixtures are registered as a scan root: the detection walks a folder the
# request named, so it re-checks that the folder is inside one before touching
# it, and refuses anything else.
if SBOM_OUTPUT_DIR="$OUT" SBOM_UI_SCAN_ROOTS="$YFIX|/host/yocto-fixtures" \
   python3 - "$ROOT_DIR" "$YFIX" <<'PY'
import os, sys
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

root = sys.argv[2]
YOCTO3 = '{"@context":"https://spdx.org/rdf/3.0.1/x","@graph":[{"type":"Tool","name":"bitbake"}]}'
YOCTO2 = '{"spdxVersion": "SPDX-2.2", "creationInfo": {"creators": ["Tool: bitbake"]}, "packages": []}'
OTHER = '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}'

def write(rel, text):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)
    # Candidates come back resolved (the containment check resolves before it
    # walks), so compare against the resolved path — which document is chosen is
    # what has to match the CLI, not how the path is spelled.
    return os.path.realpath(path)

# bitbake's own markers stand alone, so a build that emitted no SBOM is still
# recognized (and gets told which setting to add) rather than scanned as a tree.
build = os.path.join(root, "build")
img = write("build/tmp/deploy/images/qemux86-64/core-image.rootfs.spdx.json", YOCTO3)
os.makedirs(os.path.join(build, "conf"), exist_ok=True)
write("build/conf/bblayers.conf", 'BBLAYERS = "x"')
assert server.is_yocto_build_dir(build)
assert server.yocto_pick_spdx(server.yocto_spdx_candidates(build)) == img
assert server.is_yocto_build_dir(os.path.join(root, "nosbom")) is False

nosbom = os.path.join(root, "nosbom", "conf")
os.makedirs(nosbom, exist_ok=True)
write("nosbom/conf/bblayers.conf", 'BBLAYERS = "x"')
assert server.is_yocto_build_dir(os.path.join(root, "nosbom"))
assert server.yocto_spdx_candidates(os.path.join(root, "nosbom")) == []

# TMPDIR carries the C library suffix outside poky: tmp-glibc, not tmp.
oe = os.path.join(root, "oecore")
oeimg = write("oecore/tmp-glibc/deploy/images/qemuarm/core-image-base.rootfs.spdx.json", YOCTO3)
assert server.is_yocto_build_dir(oe)
assert server.yocto_pick_spdx(server.yocto_spdx_candidates(oe)) == oeimg

# An ordinary directory, and folders whose only Yocto-looking trait is a common
# name, stay directory scans — being taken over would refuse a scan the user meant.
plain = os.path.join(root, "plain")
os.makedirs(os.path.join(plain, "etc"), exist_ok=True)
assert server.is_yocto_build_dir(plain) is False
write("assets/deploy/images/banners/note.txt", "not an sbom")
assert server.is_yocto_build_dir(os.path.join(root, "assets")) is False
write("release/release.spdx.json", OTHER)
write("release/app.manifest", "")
assert server.is_yocto_build_dir(os.path.join(root, "release")) is False

# SPDX 3.x wins over 2.x even when the 2.x document was written later, since only
# 3.x carries the installed set and the build's CVE verdicts.
mixed = os.path.join(root, "mixed")
new3 = write("mixed/tmp/deploy/images/m1/new.rootfs.spdx.json", YOCTO3)
old2 = write("mixed/tmp/deploy/images/m2/old.rootfs.spdx.json", YOCTO2)
os.utime(old2, (2 ** 31 - 1, 2 ** 31 - 1))
assert server.is_spdx2_doc(old2) and not server.is_spdx2_doc(new3)
assert server.yocto_pick_spdx(server.yocto_spdx_candidates(mixed)) == new3

# bitbake publishes a timestamped file plus an IMAGE_LINK_NAME symlink to it;
# both match, and they are one document, not a choice.
linked = os.path.join(root, "linked")
real = write("linked/tmp/deploy/images/m1/img-20260101.rootfs.spdx.json", YOCTO3)
os.symlink(os.path.basename(real), os.path.join(os.path.dirname(real), "img.rootfs.spdx.json"))
write("linked/conf/bblayers.conf", 'BBLAYERS = "x"')
assert len(server.yocto_spdx_candidates(linked)) == 1, server.yocto_spdx_candidates(linked)

# A real build directory carries a per-recipe SPDX document for every recipe
# under tmp/deploy/spdx/, plus an SDK's own documents. None describe the image,
# and the browser has to reach the same answer the CLI does.
big = os.path.join(root, "bigtree")
bigimg = write("bigtree/tmp/deploy/images/qemux86-64/core-image-minimal.rootfs.spdx.json", YOCTO3)
write("bigtree/conf/bblayers.conf", 'BBLAYERS = "x"')
for i in range(300):
    write("bigtree/tmp/deploy/spdx/qemux86-64/recipe-pkg%d.spdx.json" % i, YOCTO3)
write("bigtree/tmp/deploy/sdk/poky-glibc-x86_64-core-image-minimal.rootfs.spdx.json", YOCTO3)
assert server.is_yocto_build_dir(big)
cands = server.yocto_spdx_candidates(big)
assert cands == [bigimg], cands
assert server.yocto_pick_spdx(cands) == bigimg

# Outside every allowed scan root there is nothing to detect, whatever the
# folder looks like: the walk is only safe inside the boundary.
outside = os.path.join(os.path.dirname(root), "outside-build")
os.makedirs(os.path.join(outside, "conf"), exist_ok=True)
with open(os.path.join(outside, "conf", "bblayers.conf"), "w") as fh:
    fh.write('BBLAYERS = "x"')
assert server.scan_root_dir(outside) is None
assert server.is_yocto_build_dir(outside) is False
assert server.yocto_spdx_candidates(outside) == []
PY
then
    pass "Yocto detection matches the CLI rules (markers, tmp-glibc, SPDX 3.x, symlinks)"
else
    fail "Yocto detection parity failed (see assertion above)"
fi

echo "== nested_rootfs_hint: mirrors bomlens.sh's shape check for the web UI's deep source scan =="
if python3 - "$ROOT_DIR" <<'PY'
import os, sys, tempfile
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

with tempfile.TemporaryDirectory() as root:
    def mk(*parts):
        p = os.path.join(root, *parts)
        os.makedirs(p, exist_ok=True)
        return p

    # Same four fixtures, same names and shapes, as
    # tests/test-input-routing.sh's "nested_rootfs_hint" section,
    # kept in sync deliberately (see the comment on nested_rootfs_hint in
    # scripts/bomlens.sh and in this file's own nested_rootfs_hint).

    # A directory that is itself a rootfs (etc/ + 2 of bin/sbin/usr/lib/var)
    # gets no hint -- it has nothing to add there, this check exists only for
    # the SOURCE-branch diagnostic.
    flat = mk("flat")
    for sub in ("etc", "bin", "sbin", "usr", "lib"):
        mk("flat", sub)
    assert server.nested_rootfs_hint(flat) is None, "a rootfs itself should get no hint"

    # The common wrapped-delivery shape, named relative to the picked folder --
    # what the web UI's own diagnostic will show the user.
    delivery = mk("delivery")
    mk("delivery", "release-20260919", "rootfs", "etc")
    mk("delivery", "release-20260919", "rootfs", "bin")
    mk("delivery", "release-20260919", "rootfs", "usr")
    assert server.nested_rootfs_hint(delivery) == os.path.join("release-20260919", "rootfs"), \
        server.nested_rootfs_hint(delivery)

    onelevel = mk("onelevel")
    mk("onelevel", "rootfs", "etc")
    mk("onelevel", "rootfs", "bin")
    mk("onelevel", "rootfs", "var")
    assert server.nested_rootfs_hint(onelevel) == "rootfs", server.nested_rootfs_hint(onelevel)

    # No nested rootfs anywhere -- no hint, same as an ordinary source tree.
    nodeps = mk("nodeps")
    mk("nodeps", "src")
    assert server.nested_rootfs_hint(nodeps) is None
PY
then
    pass "nested_rootfs_hint matches the CLI's shape check (self/wrapped/one-level/none)"
else
    fail "nested_rootfs_hint parity with bomlens.sh failed (see assertion above)"
fi

# A deep source scan copies and builds the folder the user chose (the added
# folder itself, or a sub-folder of it), and the nested-rootfs hint must look
# in the same place the scan covers so the CLI and web UI diagnostics agree on
# what "one or two levels below the scanned folder" means. The copy source and
# the hint both come from find_scan_entry's listing of the registered root,
# not from the request path, which keeps request input off the copytree sink.
# Guarded by source text rather than the request handler (no scan-target-src
# integration harness exists yet to drive it end to end).
if grep -qF 'hint = nested_rootfs_hint(copy_src)' "$ROOT_DIR/docker/web/server.py" \
   && grep -qF 'copy_src = base if rel_dir == "." else find_scan_entry(base, rel_dir)' "$ROOT_DIR/docker/web/server.py"; then
    pass "the deep-scan copy source and nested-rootfs hint come from the listed scan root, not the request path"
else
    fail "the deep-scan copy source / nested-rootfs hint no longer come from find_scan_entry -- did it regress to the request-derived scan_dir?"
fi

echo "== long project names: the run folder and every file name fit 255 bytes =="
LN="$WORK/longname"; mkdir -p "$LN"
LN_ASCII="$(printf 'a%.0s' $(seq 1 300))"
LN_KO="$(python3 -c "print('가' * 120)")"
if python3 - "$ROOT_DIR" "$LN_ASCII" "$LN_KO" <<'PY'
import os, sys
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
longest = "_component-versions.template.csv"
stamp = "_20261226-101010"
for name, ver in ((sys.argv[2], "1.0"), (sys.argv[3] + "x", "1.0"), ("p" * 256, "v" * 256), (sys.argv[2], "1" * 250)):
    idn = server.output_prefix(server._env_flag_value(name), server._env_flag_value(ver))
    worst = idn + stamp
    assert len((worst + longest + ".incomplete").encode("utf-8")) <= 255, (len(idn), idn)
    assert len(worst.encode("utf-8")) <= 255 and not idn.endswith("_") and "__" not in idn, idn
# under the limit: unchanged
assert server.output_prefix("My App", "1.0") == "My_App_1.0"
assert server.output_prefix("a" * 100, "2.0") == "a" * 100 + "_2.0"
assert server.output_prefix("a" * 165, "1.0") == "a" * 165 + "_1.0"
assert server.output_prefix("a" * 300, "1.0") == "a" * 166 + "_1.0"
assert server.output_prefix(sys.argv[3], "1.0").endswith("_1.0") and len(server.output_prefix(sys.argv[3], "1.0")) <= 170
PY
then
    pass "server.py cuts a long project/version id to fit 255 bytes per file name and keeps ordinary names"
else
    fail "server.py long project name id"
fi
# The container and the command line cut the same way (the same snippet, run here).
ln_ids() { # <script> <name> <version>
    ( export PROJECT_NAME="$2" PROJECT_VERSION="$3"
      if [ "${1##*/}" = "bomlens.sh" ]; then
          eval "$(grep -m1 '^container_safe()' "$1")"
          eval "$(awk '/^SAFE_PROJECT=\$\(container_safe/ { i = 1 } i { print } /^OUTPUT_FILE=/ { exit }' "$1")"
      else
          eval "$(awk '/^SAFE_PROJECT=\$\(echo/ { i = 1 } i { print } /^OUT_PREFIX=/ { exit }' "$1")"
      fi
      printf '%s_%s' "$SAFE_PROJECT" "$SAFE_VERSION" )
}
ln_ok=1
for _n in "$LN_ASCII" "${LN_KO}x" "Normal Project" "@acme/lib"; do
    for _ver in 1.0 "$(printf '9%.0s' $(seq 1 120))"; do
        _py="$(python3 -c "import sys,os; sys.path.insert(0,sys.argv[1]); import server; print(server.output_prefix(sys.argv[2], sys.argv[3]))" "$ROOT_DIR/docker/web" "$_n" "$_ver")"
        for _s in "$ROOT_DIR/docker/entrypoint.sh" "$ROOT_DIR/scripts/bomlens.sh"; do
            _sh="$(ln_ids "$_s" "$_n" "$_ver")"
            [ "$_sh" = "$_py" ] || { ln_ok=0; echo "  ${_s##*/}: '$_sh' vs server '$_py'"; }
        done
        [ "${#_py}" -le 170 ] || ln_ok=0
    done
done
[ "$(ln_ids "$ROOT_DIR/docker/entrypoint.sh" "Normal Project" 1.0)" = "Normal_Project_1.0" ] || ln_ok=0
[ "$(ln_ids "$ROOT_DIR/docker/entrypoint.sh" "$LN_ASCII" 1.0)" = "$(printf 'a%.0s' $(seq 1 166))_1.0" ] || ln_ok=0
if [ "$ln_ok" = 1 ]; then
    pass "entrypoint.sh, bomlens.sh and server.py build the same id; 300 ASCII and 120 Korean names fit, ordinary names are unchanged"
else
    fail "project id differs between entrypoint.sh, bomlens.sh and server.py, or is too long"
fi
# A run folder named by a cut id is still recognised as a result folder.
if ( . "$ROOT_DIR/docker/lib/result-folders.sh"
     lp="$(python3 -c "import sys; sys.path.insert(0,sys.argv[1]); import server; print(server.output_prefix('a'*300, '1.0'))" "$ROOT_DIR/docker/web")"
     mkdir -p "$LN/$lp"
     printf '{"project":"%s","version":"1.0"}' "$LN_ASCII" > "$LN/$lp/.scanmeta.json"
     echo '{}' > "$LN/$lp/${lp}_bom.json"
     result_folder_is "$LN/$lp" ); then
    pass "a run folder named by a cut id is still recognised as a result folder"
else
    fail "result-folders.sh does not recognise a run folder with a cut id"
fi
# An older run folder, named by the whole id and holding only .scanmeta.json, is too.
if ( . "$ROOT_DIR/docker/lib/result-folders.sh"
     old_name="$(printf 'b%.0s' $(seq 1 200))"
     old_id="${old_name}_1.0"
     mkdir -p "$LN/$old_id"
     printf '{"project":"%s","version":"1.0"}' "$old_name" > "$LN/$old_id/.scanmeta.json"
     echo '{}' > "$LN/$old_id/${old_id}_bom.json"
     result_folder_is "$LN/$old_id" ); then
    pass "a run folder named by the whole (uncut) id, recorded only in .scanmeta.json, is still recognised"
else
    fail "result-folders.sh does not recognise an older run folder with an uncut id"
fi

echo "== upload round-trip (the regression that shows as 'Failed to fetch') =="
echo "hello" > "$WORK/payload.txt"
( cd "$WORK" && zip -q sample.zip payload.txt )
resp=$(curl -fsS -F "kind=zip" -F "file=@$WORK/sample.zip" "$BASE/upload?kind=zip" 2>/dev/null)
token=$(echo "$resp" | python3 -c "import sys,json;print(json.load(sys.stdin).get('token',''))" 2>/dev/null)
if [ -n "$token" ]; then
    pass "POST /upload (zip) returns a token"
else
    fail "POST /upload did not return a token" "$resp"
fi
# The uploaded file must be saved under the token dir (traversal-safe token).
if [ -n "$token" ] && [ -n "$(find "$OUT/.uploads/$token" -name '*.zip' 2>/dev/null | head -1)" ]; then
    pass "uploaded file saved under .uploads/<token>/"
else
    fail "uploaded file not found under .uploads/<token>/" "token=$token"
fi
# Unknown kind / wrong extension / missing body are rejected, not 200.
c_kind=$(curl -s -o /dev/null -w '%{http_code}' -F "file=@$WORK/sample.zip" "$BASE/upload?kind=bogus")
[ "$c_kind" = "400" ] && pass "unknown upload kind rejected (400)" || fail "bogus kind returned $c_kind (expected 400)"
c_ext=$(curl -s -o /dev/null -w '%{http_code}' -F "kind=zip" -F "file=@$WORK/payload.txt" "$BASE/upload?kind=zip")
[ "$c_ext" = "415" ] && pass "wrong extension rejected (415)" || fail ".txt as zip returned $c_ext (expected 415)"
# CycloneDX XML is accepted: the pipeline converts it to JSON. Any other XML
# (SPDX RDF/XML in practice) is refused here rather than in the container, since
# accepting it would only spend a scan to fail, and the answer names the format
# and the fix instead of reading as "unsupported file type".
printf '<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.6"/>\n' > "$WORK/supplier.xml"
xml_ok=$(curl -s -o /dev/null -w '%{http_code}' -F "kind=sbom" -F "file=@$WORK/supplier.xml" "$BASE/upload?kind=sbom")
[ "$xml_ok" = "200" ] && pass "CycloneDX XML SBOM upload accepted (200)" || fail "CycloneDX .xml as sbom returned $xml_ok (expected 200)"
# UTF-16 (what some Windows tools write) puts a NUL between every character, so
# a plain byte search for the namespace misses it; the converter reads it fine.
printf '<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.6"/>\n' | iconv -f UTF-8 -t UTF-16 > "$WORK/supplier-u16.xml"
xml_u16=$(curl -s -o /dev/null -w '%{http_code}' -F "kind=sbom" -F "file=@$WORK/supplier-u16.xml" "$BASE/upload?kind=sbom")
[ "$xml_u16" = "200" ] && pass "UTF-16 CycloneDX XML upload accepted (200)" || fail "UTF-16 .xml as sbom returned $xml_u16 (expected 200)"
printf '<?xml version="1.0"?><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"/>\n' > "$WORK/supplier-rdf.xml"
xml_body=$(curl -s -o "$WORK/xml-resp.json" -w '%{http_code}' -F "kind=sbom" -F "file=@$WORK/supplier-rdf.xml" "$BASE/upload?kind=sbom")
[ "$xml_body" = "415" ] && pass "non-CycloneDX XML SBOM upload rejected (415)" || fail "RDF .xml as sbom returned $xml_body (expected 415)"
xml_err=$(python3 -c "import json;print(json.load(open('$WORK/xml-resp.json')).get('error',''))" 2>/dev/null)
case "$xml_err" in
    *"Only CycloneDX XML is read"*) pass "the 415 names the accepted XML format and the fix" ;;
    *) fail "XML upload error text unexpected" "got '$xml_err'" ;;
esac
# A JSON SBOM upload is unaffected by that guard.
printf '{"bomFormat":"CycloneDX","specVersion":"1.6","version":1}\n' > "$WORK/supplier.json"
c_json=$(curl -s -o /dev/null -w '%{http_code}' -F "kind=sbom" -F "file=@$WORK/supplier.json" "$BASE/upload?kind=sbom")
[ "$c_json" = "200" ] && pass "JSON SBOM upload still accepted (200)" || fail ".json as sbom returned $c_json (expected 200)"

# A supplier SBOM that cannot be parsed is refused at upload, each way with its
# own code, so no scan is spent on it and the screen can say whose problem it is.
# Only parse failures are refused: a document that parses but breaks the schema
# (or is not an SBOM at all) is still accepted and judged by the conformance check.
: > "$WORK/empty.json"
printf '   \n\t\n' > "$WORK/blank.json"
printf '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"a","version":"1"},{"name":"b' > "$WORK/cut-in-string.json"
printf '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"a","version":"1"},' > "$WORK/cut-after-comma.json"
printf 'this is a plain text note, not an SBOM\n' > "$WORK/plain.json"
printf '{"bomFormat": "CycloneDX" "specVersion": "1.6"}\n' > "$WORK/syntax.json"
printf '{"hello":"world"}\n' > "$WORK/other-json.json"
printf '{"bomFormat":"CycloneDX","specVersion":"9.9","components":"not-a-list"}\n' > "$WORK/schema-bad.json"
: > "$WORK/empty.xml"
up_code() { # file -> "<status> <code>"
    local st
    st=$(curl -s -o "$WORK/up-resp.json" -w '%{http_code}' -F "kind=sbom" -F "file=@$1" "$BASE/upload?kind=sbom")
    echo "$st $(python3 -c "import json;print(json.load(open('$WORK/up-resp.json')).get('code',''))" 2>/dev/null)"
}
[ "$(up_code "$WORK/empty.json")" = "422 SBOM_FILE_EMPTY" ] && pass "0-byte .json SBOM refused with SBOM_FILE_EMPTY (422)" || fail "empty .json SBOM not refused as SBOM_FILE_EMPTY" "$(up_code "$WORK/empty.json")"
[ "$(up_code "$WORK/empty.xml")" = "422 SBOM_FILE_EMPTY" ] && pass "0-byte .xml SBOM refused with SBOM_FILE_EMPTY" || fail "empty .xml SBOM not refused as SBOM_FILE_EMPTY" "$(up_code "$WORK/empty.xml")"
[ "$(up_code "$WORK/blank.json")" = "422 SBOM_FILE_EMPTY" ] && pass "blank-only .json SBOM refused with SBOM_FILE_EMPTY" || fail "blank .json SBOM not refused as SBOM_FILE_EMPTY" "$(up_code "$WORK/blank.json")"
[ "$(up_code "$WORK/cut-in-string.json")" = "422 SBOM_JSON_TRUNCATED" ] && pass "JSON cut inside a string refused with SBOM_JSON_TRUNCATED" || fail "JSON cut inside a string not SBOM_JSON_TRUNCATED" "$(up_code "$WORK/cut-in-string.json")"
[ "$(up_code "$WORK/cut-after-comma.json")" = "422 SBOM_JSON_TRUNCATED" ] && pass "JSON cut after a comma refused with SBOM_JSON_TRUNCATED" || fail "JSON cut after a comma not SBOM_JSON_TRUNCATED" "$(up_code "$WORK/cut-after-comma.json")"
[ "$(up_code "$WORK/plain.json")" = "422 SBOM_NOT_RECOGNIZED" ] && pass "plain text named .json refused with SBOM_NOT_RECOGNIZED" || fail "plain text .json not SBOM_NOT_RECOGNIZED" "$(up_code "$WORK/plain.json")"
[ "$(up_code "$WORK/syntax.json")" = "422 SBOM_NOT_RECOGNIZED" ] && pass "JSON with a syntax error in the middle refused with SBOM_NOT_RECOGNIZED" || fail "mid-file JSON syntax error not SBOM_NOT_RECOGNIZED" "$(up_code "$WORK/syntax.json")"
[ "$(up_code "$WORK/other-json.json" | cut -d' ' -f1)" = "200" ] && pass "valid JSON that is not an SBOM is accepted (judged by the conformance check)" || fail "valid non-SBOM JSON was refused at upload" "$(up_code "$WORK/other-json.json")"
[ "$(up_code "$WORK/schema-bad.json" | cut -d' ' -f1)" = "200" ] && pass "valid JSON that breaks the CycloneDX schema is accepted (never refused at upload)" || fail "schema-violating JSON was refused at upload" "$(up_code "$WORK/schema-bad.json")"
# A refused upload leaves nothing behind that a scan could pick up.
if [ -z "$(find "$OUT/.uploads" -name 'empty.json' 2>/dev/null | head -1)" ] && [ -z "$(find "$OUT/.uploads" -name 'plain.json' 2>/dev/null | head -1)" ]; then
    pass "a refused SBOM upload leaves no file under .uploads/"
else
    fail "a refused SBOM upload left its file under .uploads/"
fi

# Regression: the filename sanitizer used to be an ASCII-only allowlist
# (re.sub(r"[^A-Za-z0-9._-]", "_", ...)), so a Korean filename — the common
# case for this product's users, not an edge case — came back as a run of
# underscores. It must now only strip what is genuinely unsafe (Windows-
# illegal characters, since this upload can be bind-mounted back onto a
# Windows host) while preserving non-ASCII scripts.
ko_resp=$(curl -fsS -F "kind=zip" -F "file=@$WORK/sample.zip;filename=사내프로젝트.zip" "$BASE/upload?kind=zip" 2>/dev/null)
ko_fn=$(echo "$ko_resp" | python3 -c "import sys,json;print(json.load(sys.stdin).get('filename',''))" 2>/dev/null)
[ "$ko_fn" = "사내프로젝트.zip" ] && pass "Korean upload filename survives sanitization intact" \
    || fail "Korean upload filename was mangled" "got '$ko_fn' from $ko_resp"

# Windows-illegal characters must still be neutralized (this filename can end
# up as a real path on a Windows host via Docker Desktop's file sharing).
win_resp=$(curl -fsS -F "kind=zip" -F 'file=@'"$WORK"'/sample.zip;filename=a<b>c:d.zip' "$BASE/upload?kind=zip" 2>/dev/null)
win_fn=$(echo "$win_resp" | python3 -c "import sys,json;print(json.load(sys.stdin).get('filename',''))" 2>/dev/null)
if printf '%s' "$win_fn" | grep -qE '[<>:]'; then
    fail "Windows-illegal characters survived sanitization" "got '$win_fn' from $win_resp"
else
    pass "Windows-illegal characters (<>:) are still neutralized"
fi

# Most vendors ship a firmware download as a zip, and the CLI has always taken
# one. The upload form used to refuse the same file because the extension was
# missing from the firmware list, so a scan the CLI could run had no path
# through the UI at all.
cp "$WORK/sample.zip" "$WORK/vendor-firmware.zip"
c_fw=$(curl -s -o /dev/null -w '%{http_code}' -F "kind=firmware" \
       -F "file=@$WORK/vendor-firmware.zip" "$BASE/upload?kind=firmware")
[ "$c_fw" = "200" ] && pass "a zip is accepted as firmware, as the CLI accepts it" \
    || fail "a firmware zip returned $c_fw (expected 200)" \
            "the CLI scans vendor firmware shipped as .zip; the form must not refuse it"
# The list stays a list, though — an arbitrary extension is still refused.
c_fw_bad=$(curl -s -o /dev/null -w '%{http_code}' -F "kind=firmware" \
           -F "file=@$WORK/payload.txt" "$BASE/upload?kind=firmware")
[ "$c_fw_bad" = "415" ] && pass "a .txt is still refused as firmware (415)" \
    || fail ".txt as firmware returned $c_fw_bad (expected 415)"

# An AI model weight file, read by its own header (MODE=MODELFILE). The cap is
# in gigabytes because that is what a quantized model weighs, and .bin stays out
# of the list on purpose: it names both a checkpoint and a firmware image.
printf 'GGUF\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00' \
    > "$WORK/tiny.gguf"
c_ml=$(curl -s -o /dev/null -w '%{http_code}' -F "kind=model" \
       -F "file=@$WORK/tiny.gguf" "$BASE/upload?kind=model")
[ "$c_ml" = "200" ] && pass "a .gguf is accepted as a model upload" \
    || fail "a model upload returned $c_ml (expected 200)"
c_ml_bad=$(curl -s -o /dev/null -w '%{http_code}' -F "kind=model" \
           -F "file=@$WORK/payload.txt" "$BASE/upload?kind=model")
[ "$c_ml_bad" = "415" ] && pass "a .txt is refused as a model file (415)" \
    || fail ".txt as model returned $c_ml_bad (expected 415)"
if python3 - "$SERVER" <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("server", sys.argv[1])
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)
# 8 GB: the common quantized sizes fit, and anything past it is a CLI job.
assert server.MAX_BYTES["model"] == 8 * 1024 * 1024 * 1024, server.MAX_BYTES["model"]
exts = server.UPLOAD_EXTS["model"]
for want in (".gguf", ".safetensors", ".pt", ".onnx", ".npz"):
    assert want in exts, (want, exts)
# .bin belongs to firmware; a checkpoint named .bin goes through the CLI.
assert ".bin" not in exts, exts
assert ".bin" in server.UPLOAD_EXTS["firmware"], server.UPLOAD_EXTS["firmware"]
PY
then
    pass "model upload cap is 8 GB and .bin stays with firmware"
else
    fail "model upload kind contract failed (see assertion above)"
fi

# A Yocto SPDX 2.2 build deploys one <image>.spdx.tar.zst and no document, so
# that archive is the only SBOM such a build can hand over. It has to be
# uploadable, while a bare zstd tarball stays out.
printf "not a real archive" > "$WORK/core-image-minimal.rootfs.spdx.tar.zst"  # content only; an empty file is refused
: > "$WORK/something.tar.zst"
zst_tok=$(curl -fsS -F "kind=sbom" -F "file=@$WORK/core-image-minimal.rootfs.spdx.tar.zst" \
    "$BASE/upload?kind=sbom" 2>/dev/null \
    | python3 -c "import sys,json;print(json.load(sys.stdin).get('token',''))" 2>/dev/null)
[ -n "$zst_tok" ] && pass "a Yocto SPDX 2.x archive uploads as an SBOM" \
    || fail ".spdx.tar.zst was refused as an SBOM upload"
c_zst=$(curl -s -o /dev/null -w '%{http_code}' -F "kind=sbom" -F "file=@$WORK/something.tar.zst" "$BASE/upload?kind=sbom")
[ "$c_zst" = "415" ] && pass "a bare zstd tarball is still refused (415)" \
    || fail "something.tar.zst as sbom returned $c_zst (expected 415)"
# The extension has to survive the save, or the scanner cannot tell what it got.
[ -n "$zst_tok" ] && [ -n "$(find "$OUT/.uploads/$zst_tok" -name '*.spdx.tar.zst' 2>/dev/null | head -1)" ] \
    && pass "the archive keeps its extension where the scanner reads it" \
    || fail "uploaded archive lost its .spdx.tar.zst name"

echo "== upload size caps are enforced before the body is read =="
# The SBOM cap is sized from measurement, not taste: a Yocto core-image-minimal
# SPDX 3.0 document is 15.8 MB and parsing peaks around 4.8x the file size, so the
# cap has to clear real build-system output while still bounding memory. Guarding
# the declared Content-Length means an oversized upload costs nothing to refuse —
# assert that, rather than actually sending 100 MB.
sbom_cap=$(python3 - "$ROOT_DIR/docker/web/server.py" <<'PY'
import re, sys
src = open(sys.argv[1]).read()
m = re.search(r'"sbom":\s*(\d+)\s*\*\s*1024\s*\*\s*1024', src)
print(m.group(1) if m else "0")
PY
)
[ "${sbom_cap:-0}" -ge 25 ] \
    && pass "sbom upload cap is at least 25 MB (declared: ${sbom_cap} MB)" \
    || fail "sbom cap is ${sbom_cap} MB — too small for build-system SBOMs"
# An over-cap declaration is refused with 413 without streaming a body, and the
# message names the limit so the user knows whether trimming the file would help.
over=$(( (sbom_cap + 1) * 1024 * 1024 ))
cap_resp=$(curl -s -o "$WORK/cap.out" -w '%{http_code}' -X POST \
    -H "Content-Type: multipart/form-data; boundary=zz" \
    -H "Content-Length: $over" \
    --max-time 10 "$BASE/upload?kind=sbom" 2>/dev/null || echo "000")
if [ "$cap_resp" = "413" ]; then
    pass "over-cap upload refused with 413 before the body is read"
    grep -q "limit" "$WORK/cap.out" 2>/dev/null \
        && pass "413 response names the limit" \
        || fail "413 body does not mention the limit: $(head -c 200 "$WORK/cap.out")"
else
    fail "over-cap upload returned $cap_resp (expected 413)"
fi

echo "== package upload: the accepted extensions are the measured ones =="
# A build artifact instead of source. The list is measured (see the archive
# table in the plan): java archives and OS packages are readable as a file, a
# wheel is readable once unpacked, and formats that yield nothing either way are
# not accepted at all — receiving one would produce an empty scan that reads as
# a broken feature.
: > "$WORK/lib.jar"
resp=$(curl -fsS -F "kind=package" -F "file=@$WORK/lib.jar" "$BASE/upload?kind=package" 2>/dev/null)
ptoken=$(echo "$resp" | python3 -c "import sys,json;print(json.load(sys.stdin).get('token',''))" 2>/dev/null)
if [ -n "$ptoken" ]; then
    pass "POST /upload (package, .jar) returns a token"
else
    fail "package upload did not return a token" "$resp"
fi
: > "$WORK/lib.gem"
c_gem=$(curl -s -o /dev/null -w '%{http_code}' -F "kind=package" -F "file=@$WORK/lib.gem" "$BASE/upload?kind=package")
[ "$c_gem" = "415" ] && pass ".gem rejected (415) — measured at zero components" \
                     || fail ".gem returned $c_gem (expected 415)"

echo "== git-cred stash returns a credId =="
cid=$(curl -fsS -X POST -H "Content-Type: application/json" -d '{"token":"ghp_demo"}' "$BASE/git-cred" 2>/dev/null \
      | python3 -c "import sys,json;print(json.load(sys.stdin).get('credId',''))" 2>/dev/null)
[ -n "$cid" ] && pass "POST /git-cred returns a credId" || fail "/git-cred did not return a credId"

echo "== component Risk/Scope join (sbom_summary) =="
# Fixtures: flask is a direct dep; werkzeug/jinja2 are transitive. werkzeug has
# two CVEs (one CRITICAL) — the second's purl carries a qualifier to prove the
# join normalizes. openssl (flat SBOM, no graph) joins risk by name/version and
# has no scope. Malformed security must not crash the summary.
cat > "$OUT/demo_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX",
 "metadata":{"component":{"bom-ref":"root","name":"demo","version":"1.0"}},
 "components":[
   {"bom-ref":"pkg:pypi/flask@2.0","name":"flask","version":"2.0","type":"library","purl":"pkg:pypi/flask@2.0"},
   {"bom-ref":"pkg:pypi/werkzeug@2.0","name":"werkzeug","version":"2.0","type":"library","purl":"pkg:pypi/werkzeug@2.0"},
   {"bom-ref":"pkg:pypi/jinja2@3.0","name":"jinja2","version":"3.0","type":"library","purl":"pkg:pypi/jinja2@3.0"}
 ],
 "dependencies":[
   {"ref":"root","dependsOn":["pkg:pypi/flask@2.0"]},
   {"ref":"pkg:pypi/flask@2.0","dependsOn":["pkg:pypi/werkzeug@2.0","pkg:pypi/jinja2@3.0"]}
 ]}
JSON
cat > "$OUT/demo_1.0_security.json" <<'JSON'
{"Results":[{"Vulnerabilities":[
  {"VulnerabilityID":"CVE-1","Severity":"CRITICAL","PkgName":"werkzeug","InstalledVersion":"2.0","PkgIdentifier":{"PURL":"pkg:pypi/werkzeug@2.0"}},
  {"VulnerabilityID":"CVE-2","Severity":"LOW","PkgName":"werkzeug","InstalledVersion":"2.0","PkgIdentifier":{"PURL":"pkg:pypi/werkzeug@2.0?foo=bar"}}
]}]}
JSON
cat > "$OUT/flat_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","components":[{"name":"openssl","version":"3.0","type":"library","purl":"pkg:generic/openssl@3.0"}]}
JSON
cat > "$OUT/flat_1.0_security.json" <<'JSON'
{"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-X","Severity":"HIGH","PkgName":"openssl","InstalledVersion":"3.0"}]}]}
JSON
cat > "$OUT/bad_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","components":[{"name":"a","version":"1","type":"library"}]}
JSON
printf 'not json{' > "$OUT/bad_1.0_security.json"
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
demo = {r["name"]: r for r in server.sbom_summary("demo_1.0")["componentList"]}
assert demo["flask"]["scope"] == "direct", demo["flask"]
assert demo["werkzeug"]["scope"] == "transitive", demo["werkzeug"]
assert demo["jinja2"]["scope"] == "transitive", demo["jinja2"]
assert demo["werkzeug"]["maxSeverity"] == "CRITICAL", demo["werkzeug"]
assert demo["werkzeug"]["vulnCount"] == 2, demo["werkzeug"]
assert "maxSeverity" not in demo["flask"], demo["flask"]
flat = {r["name"]: r for r in server.sbom_summary("flat_1.0")["componentList"]}
assert "scope" not in flat["openssl"], flat["openssl"]
assert flat["openssl"]["maxSeverity"] == "HIGH", flat["openssl"]
assert flat["openssl"]["vulnCount"] == 1, flat["openssl"]
bad = {r["name"]: r for r in server.sbom_summary("bad_1.0")["componentList"]}
assert "maxSeverity" not in bad["a"], bad["a"]
PY
then
    pass "Risk/Scope join (direct/transitive, purl + name/version, no-graph, malformed)"
else
    fail "Risk/Scope join produced wrong values (see assertion above)"
fi
echo "== component fields and dependents (sbom_summary) =="
# Supplier, "has a hash" and the number of components depending on each row. The
# root's own edges do not count, a cycle counts once per side, and a flat SBOM
# has no dependents at all.
cat > "$OUT/fields_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX",
 "metadata":{"component":{"bom-ref":"root","name":"fields","version":"1.0"}},
 "components":[
   {"bom-ref":"a","name":"a","version":"1","supplier":{"name":"Acme"},"hashes":[{"alg":"SHA-256","content":"ab"}]},
   {"bom-ref":"b","name":"b","version":"1","supplier":"not-an-object","hashes":[{"alg":"MD5"}]},
   {"name":"c","version":"1","purl":"pkg:npm/c@1","hashes":"x"}
 ],
 "dependencies":[
   {"ref":"root","dependsOn":["a"]},
   {"ref":"a","dependsOn":["b","pkg:npm/c@1","a"]},
   {"ref":"b","dependsOn":["a","pkg:npm/c@1","pkg:npm/c@1"]}
 ]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
s = server.sbom_summary("fields_1.0")
assert s["componentFields"] is True, s
rows = {r["name"]: r for r in s["componentList"]}
assert (rows["a"]["supplier"], rows["a"]["hasHash"], rows["a"]["ref"]) == ("Acme", True, "a"), rows["a"]
assert (rows["b"]["supplier"], rows["b"]["hasHash"]) == ("", False), rows["b"]
assert rows["c"]["hasHash"] is False and "ref" not in rows["c"], rows["c"]
assert [rows[n]["dependents"] for n in "abc"] == [1, 1, 2], rows
flat = server.sbom_summary("flat_1.0")["componentList"][0]
assert "dependents" not in flat, flat
PY
then
    pass "rows carry supplier, hasHash and dependents (self-edge, root edge, flat SBOM)"
else
    fail "component fields or dependents are wrong (see assertion above)"
fi
echo "== compilerMarkOnly flag (sbom_summary) =="
cat > "$OUT/cmark_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX",
 "metadata":{"component":{"bom-ref":"root","name":"cmark","version":"1.0"}},
 "components":[
   {"name":"gcc","version":"12.2.0","purl":"pkg:generic/gcc@12.2.0","properties":[{"name":"bomlens:evidenceGrade","value":"compiler-mark"}]},
   {"name":"libx.so","properties":[{"name":"bomlens:evidenceGrade","value":"presence-only"}]},
   {"name":"zlib","version":"1.3","purl":"pkg:generic/zlib@1.3"}
 ]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
rows = {r["name"]: r for r in server.sbom_summary("cmark_1.0")["componentList"]}
assert rows["gcc"]["compilerMarkOnly"] is True and rows["gcc"]["presenceOnly"] is False, rows["gcc"]
assert rows["libx.so"]["compilerMarkOnly"] is False and rows["libx.so"]["presenceOnly"] is True, rows["libx.so"]
assert rows["zlib"]["compilerMarkOnly"] is False and rows["zlib"]["presenceOnly"] is False, rows["zlib"]
PY
then
    pass "rows carry compilerMarkOnly apart from presenceOnly"
else
    fail "compilerMarkOnly flag is wrong (see assertion above)"
fi
echo "== EOL flag surfaced + counted (sbom_summary) =="
# enrich-eol.sh writes bomlens:eol / bomlens:eol:date on mapped components.
# sbom_summary must surface them per-row (eol/eolDate) and aggregate: eolCount =
# every eol=true; atRiskCount = eol=true that ALSO has a vulnerability (the
# actionable set). boot has a CVE (at risk); ex is EOL but clean; dj is supported;
# lo is unmapped (no property, not counted).
cat > "$OUT/eolsum_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX",
 "components":[
   {"name":"boot","version":"3.2.0","type":"library","purl":"pkg:maven/org.springframework.boot/boot@3.2.0",
    "properties":[{"name":"bomlens:eol","value":"true"},{"name":"bomlens:eol:date","value":"2024-12-31"}]},
   {"name":"ex","version":"3.0","type":"library","purl":"pkg:npm/ex@3.0",
    "properties":[{"name":"bomlens:eol","value":"true"}]},
   {"name":"dj","version":"5.0","type":"library","purl":"pkg:pypi/dj@5.0",
    "properties":[{"name":"bomlens:eol","value":"false"},{"name":"bomlens:eol:date","value":"2099-01-01"}]},
   {"name":"lo","version":"4.0","type":"library","purl":"pkg:npm/lo@4.0"}
 ]}
JSON
cat > "$OUT/eolsum_1.0_security.json" <<'JSON'
{"Results":[{"Vulnerabilities":[
  {"VulnerabilityID":"CVE-9","Severity":"HIGH","PkgName":"boot","InstalledVersion":"3.2.0","PkgIdentifier":{"PURL":"pkg:maven/org.springframework.boot/boot@3.2.0"}}
]}]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
s = server.sbom_summary("eolsum_1.0")
assert s["eolCount"] == 2, s              # boot + ex
assert s["atRiskCount"] == 1, s           # boot (EOL + CVE); ex is EOL but clean
rows = {r["name"]: r for r in s["componentList"]}
assert rows["boot"]["eol"] == "true", rows["boot"]
assert rows["boot"]["eolDate"] == "2024-12-31", rows["boot"]
assert rows["boot"]["vulnCount"] == 1, rows["boot"]
assert rows["ex"]["eol"] == "true", rows["ex"]
assert "eolDate" not in rows["ex"], rows["ex"]      # no date property -> absent
assert rows["dj"]["eol"] == "false", rows["dj"]
assert "eol" not in rows["lo"], rows["lo"]          # unmapped -> no eol field
PY
then
    pass "EOL surfaced per-row and aggregated (eolCount/atRiskCount, date, unmapped skip)"
else
    fail "EOL summary produced wrong values (see assertion above)"
fi
echo "== malicious flag surfaced + counted (sbom_summary) =="
# enrich-malicious.sh writes bomlens:malicious plus the advisory id and snapshot
# date. sbom_summary must surface them per-row and count them separately from
# the vulnerability figures — a malicious package is removed, not patched, so
# folding it into maxSeverity would file it under the wrong action.
cat > "$OUT/malsum_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX",
 "components":[
   {"name":"evil","version":"1.0","type":"library","purl":"pkg:npm/evil@1.0",
    "properties":[{"name":"bomlens:malicious","value":"true"},
                  {"name":"bomlens:malicious:id","value":"MAL-2024-1"},
                  {"name":"bomlens:malicious:source","value":"osv.dev@2026-01-02"}]},
   {"name":"honest","version":"2.0","type":"library","purl":"pkg:npm/honest@2.0"}
 ]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
s = server.sbom_summary("malsum_1.0")
assert s["maliciousCount"] == 1, s
rows = {r["name"]: r for r in s["componentList"]}
assert rows["evil"]["malicious"] is True, rows["evil"]
assert rows["evil"]["maliciousId"] == "MAL-2024-1", rows["evil"]
assert rows["evil"]["maliciousSource"] == "osv.dev@2026-01-02", rows["evil"]
# Kept out of the severity figures on purpose.
assert "maxSeverity" not in rows["evil"], rows["evil"]
assert "malicious" not in rows["honest"], rows["honest"]
PY
then
    pass "malicious flag surfaced per-row (id, snapshot) and counted apart from severities"
else
    fail "malicious summary produced wrong values (see assertion above)"
fi
# No flagged component -> the count is absent, not zero. The snapshot may simply
# not have been bundled, and a zero would read as an all-clear nobody checked.
cat > "$OUT/malnone_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","components":[{"name":"a","version":"1","type":"library","purl":"pkg:npm/a@1"}]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
s = server.sbom_summary("malnone_1.0")
assert "maliciousCount" not in s, s
PY
then
    pass "nothing flagged -> maliciousCount absent (never a reassuring zero)"
else
    fail "maliciousCount was present with nothing flagged"
fi
# A flagged package nested in another library is flagged by
# enrich-malicious.sh and counted by --fail-on malicious-package. It is listed
# after the library holding it, as a row of its own, and counted once.
cat > "$OUT/malnest_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX",
 "components":[
   {"name":"top","version":"1.0","type":"library","purl":"pkg:npm/top@1.0",
    "components":[
      "not-an-object",
      {"name":"mid","version":"2.0","type":"library","purl":"pkg:npm/mid@2.0",
       "components":[
         {"name":"deep","version":"3.0","type":"library","purl":"pkg:npm/deep@3.0",
          "properties":[{"name":"bomlens:malicious","value":"true"}]}]},
      {"name":"evil","version":"1.0","type":"library","purl":"pkg:npm/evil@1.0",
       "properties":[{"name":"bomlens:malicious","value":"true"},
                     {"name":"bomlens:malicious:id","value":"MAL-2024-1"}]}]},
   {"name":"honest","version":"2.0","type":"library","purl":"pkg:npm/honest@2.0"}
 ]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
s = server.sbom_summary("malnest_1.0")
assert s["maliciousCount"] == 2, s
assert [r["name"] for r in s["componentList"]] == ["top", "mid", "deep", "evil", "honest"], s["componentList"]
rows = {r["name"]: r for r in s["componentList"]}
# top itself is not flagged; the flagged packages are rows of their own, so
# no row names them as nested.
assert "malicious" not in rows["top"], rows["top"]
assert rows["deep"]["malicious"] is True and rows["evil"]["malicious"] is True, rows
assert rows["evil"]["maliciousId"] == "MAL-2024-1", rows["evil"]
assert all("nestedMalicious" not in r for r in rows.values()), rows
PY
then
    pass "nested malicious packages listed as rows of their own and counted once"
else
    fail "nested malicious packages missing from maliciousCount or the rows"
fi
# A license conflict nested in another component is stamped by
# normalize-sbom.sh and counted in conflictCounts. It is listed after the
# component holding it, as a row of its own with its verdict.
python3 - "$OUT/licnest_1.0_bom.json" <<'GEN'
import json, sys
def conf(name, verdict, why=None):
    props = [{"name": "bomlens:licenseConflict", "value": verdict}]
    if why is not None:
        props.append({"name": "bomlens:licenseConflict:why", "value": why})
    return {"name": name, "version": "1.0", "type": "library",
            "purl": "pkg:npm/%s@1.0" % name, "properties": props}
deep = conf("deep", "incompatible", "Strong copyleft under a permissive outbound license.")
mid = conf("mid", "compatible")
mid["components"] = [deep]
top = conf("top", "conditional", "top reason")
cond = conf("cond", "conditional")
cond["group"] = "org.example"
cond["licenses"] = [{"license": {"id": "LGPL-2.1-only"}}]
cond["properties"].append({"name": "bomlens:licenseReview", "value": "non-commercial"})
noname = {"properties": [{"name": "bomlens:licenseConflict", "value": "incompatible"}]}
top["components"] = ["not-an-object", mid, cond, conf("unk", "unknown"), noname]
many = {"name": "many", "version": "1.0", "type": "library", "purl": "pkg:npm/many@1.0",
        "components": [conf("n%02d" % i, "incompatible", "r") for i in range(23)]}
json.dump({"bomFormat": "CycloneDX", "components": [top, conf("honest", "compatible"), many]},
          open(sys.argv[1], "w"))
# Rows a long list keeps: plain ones first in the document, then a row holding
# a nested conflict and a row with a conflict of its own.
plain = [{"name": "p%d" % i, "version": "1.0", "type": "library"} for i in range(3)]
holder = {"name": "holder", "version": "1.0", "type": "library",
          "components": [conf("inner", "conditional")]}
json.dump({"bomFormat": "CycloneDX",
           "components": plain + [holder, conf("own", "incompatible"), conf("fine", "compatible")]},
          open(sys.argv[1].replace("licnest_1.0", "licorder_1.0"), "w"))
GEN
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
s = server.sbom_summary("licnest_1.0")
names = [r["name"] for r in s["componentList"]]
assert names == ["top", "mid", "deep", "cond", "unk", "", "honest", "many"] + ["n%02d" % i for i in range(23)], names
rows = {r["name"]: r for r in s["componentList"]}
top = rows["top"]
# Each row keeps its own verdict, and no row names nested ones: they are rows.
assert top["licenseConflict"] == "conditional", top
assert rows["deep"]["licenseConflict"] == "incompatible", rows["deep"]
assert rows["cond"]["licenseConflict"] == "conditional", rows["cond"]
assert rows["cond"]["licenseReview"] == "non-commercial", rows["cond"]
assert rows[""]["licenseConflict"] == "incompatible", rows[""]
assert all("nestedLicenseConflict" not in r for r in s["componentList"]), s["componentList"]
# A list too long to send whole (over MAX_COMPONENT_ROWS) puts the rows the
# conflict list needs first, the rest in document order.
import json
doc = json.load(open(os.path.join(os.environ["SBOM_OUTPUT_DIR"], "licorder_1.0_bom.json")))
order = [c["name"] for c in server._rows_first(doc["components"], {}, {})]
assert order == ["holder", "own", "p0", "p1", "p2", "fine"], order
PY
then
    pass "nested license conflicts listed as rows of their own, and conflict rows kept first in a long list"
else
    fail "nested license conflicts missing from the rows"
fi
# A dependency nested in another component gets a license-conflict verdict
# from normalize-sbom.sh and is counted by --fail-on license-conflict, so the
# summary's conflict tally includes it.
cat > "$OUT/lcnest_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX",
 "metadata":{"component":{"name":"app","version":"1.0","licenses":[{"license":{"id":"Apache-2.0"}}]}},
 "components":[
   {"name":"top","version":"1.0","type":"library","purl":"pkg:npm/top@1.0",
    "properties":[{"name":"bomlens:licenseConflict","value":"compatible"}],
    "components":[
      "not-an-object",
      {"name":"mid","version":"2.0","type":"library","purl":"pkg:npm/mid@2.0",
       "properties":[{"name":"bomlens:licenseConflict","value":"conditional"}],
       "components":[
         {"name":"deep","version":"3.0","type":"library","purl":"pkg:npm/deep@3.0",
          "properties":[{"name":"bomlens:licenseConflict","value":"incompatible"}]}]}]},
   {"name":"other","version":"2.0","type":"library","purl":"pkg:npm/other@2.0",
    "properties":[{"name":"bomlens:licenseConflict","value":"unknown"}]}
 ]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
s = server.sbom_summary("lcnest_1.0")
assert s["outboundLicense"] == "Apache-2.0", s
assert s["conflictCounts"] == {"incompatible": 1, "conditional": 1, "unknown": 1, "compatible": 1}, s["conflictCounts"]
PY
then
    pass "nested license-conflict verdicts are counted in conflictCounts"
else
    fail "nested license-conflict verdicts missing from conflictCounts"
fi
# One rule for the totals over every depth (sp_every_package in
# docker/lib/source-project.jq, _every_component over the rows here): the
# license-conflict verdicts are counted over the packages of the product, once
# by bom-ref, a project of a source tree and an AI usage item left out, a file
# a component delivers kept. The web UI, the risk report and --fail-on must
# give one answer for the same SBOM.
mkdir -p "$OUT/ccagree_1.0"
cat > "$OUT/ccagree_1.0/ccagree_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
 "metadata":{"component":{"bom-ref":"root","name":"dev","version":"1.0","type":"application","licenses":[{"license":{"id":"Apache-2.0"}}]}},
 "components":[
  {"bom-ref":"proj","name":"proj","version":"1","type":"application","purl":"pkg:generic/proj@1",
   "properties":[{"name":"bomlens:source-project","value":"true"},{"name":"bomlens:licenseConflict","value":"unknown"}],
   "components":[
    {"bom-ref":"busybox","name":"busybox","version":"1.36","type":"library","purl":"pkg:generic/busybox@1.36",
     "licenses":[{"license":{"id":"GPL-2.0-only"}}],
     "properties":[{"name":"bomlens:licenseConflict","value":"incompatible"}],
     "components":[{"bom-ref":"busybox#f","name":"busybox.bin","type":"file","licenses":[{"license":{"id":"GPL-3.0-only"}}],
       "properties":[{"name":"bomlens:licenseConflict","value":"incompatible"}]}]},
    {"bom-ref":"nolic","name":"nolic","version":"1","type":"library","purl":"pkg:generic/nolic@1",
     "properties":[{"name":"bomlens:licenseConflict","value":"unknown"}]}]},
  {"bom-ref":"aiu","name":"openai-call","type":"application",
   "properties":[{"name":"bomlens:ai:usage","value":"hosted-model"},{"name":"bomlens:licenseConflict","value":"unknown"}]},
  {"bom-ref":"mit","name":"mit","version":"1","type":"library","purl":"pkg:generic/mit@1","licenses":[{"license":{"id":"MIT"}}],
   "properties":[{"name":"bomlens:licenseConflict","value":"compatible"}],
   "components":[
    {"bom-ref":"nolic","name":"nolic","version":"1","type":"library","purl":"pkg:generic/nolic@1",
     "properties":[{"name":"bomlens:licenseConflict","value":"unknown"}]},
    {"bom-ref":"mit#f","name":"mit.bin","type":"file","licenses":[{"license":{"id":"GPL-3.0-only"}}],
     "properties":[{"name":"bomlens:licenseConflict","value":"incompatible"}]}]}]}
JSON
cp "$OUT/ccagree_1.0/ccagree_1.0_bom.json" "$WORK/ccagree_p_bom.json"
mkdir -p "$WORK/ccagree-risk" && cp "$WORK/ccagree_p_bom.json" "$WORK/ccagree-risk/p_bom.json"
( cd "$WORK/ccagree-risk" && MODE=SOURCE bash "$ROOT_DIR/docker/lib/generate-risk-report.sh" p p >/dev/null 2>&1 )
MODE=SOURCE bash "$ROOT_DIR/docker/lib/evaluate-gate.sh" "$WORK/ccagree_p_bom.json" "$WORK/ccagree-gate" license-conflict >/dev/null 2>&1
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" "$WORK" <<'PY'
import sys, os, re
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
server.write_scanmeta(os.path.join(os.environ["SBOM_OUTPUT_DIR"], "ccagree_1.0"), {"source": "folder", "mode": "SOURCE"})
server.record_file_mode(server.run_file(os.path.basename(os.path.join(os.environ["SBOM_OUTPUT_DIR"], "ccagree_1.0")), "_bom.json"), "SOURCE")
s = server.sbom_summary("ccagree_1.0")
cc = s["conflictCounts"]
# busybox and its file, and the file of mit: 3 incompatible; nolic once (the
# nested copy under mit repeats its bom-ref); the project and the AI usage
# item are not packages.
assert cc == {"incompatible": 3, "conditional": 0, "unknown": 1, "compatible": 1}, cc
work = sys.argv[2]
md = open(os.path.join(work, "ccagree-risk", "p_risk-report.md")).read()
m = re.search(r"\| `Apache-2.0` \| (\d+) \| (\d+) \| (\d+) \|", md)
assert m and [int(x) for x in m.groups()] == [cc["incompatible"], cc["conditional"], cc["unknown"]], (m and m.groups(), cc)
gate = open(os.path.join(work, "ccagree-gate_gate.result")).read()
assert "3 component(s) incompatible with Apache-2.0" in gate and "(1 component(s) could not be assessed)" in gate, gate
PY
then
    pass "the web UI, the risk report and the gate count the license conflicts of one SBOM the same (project and AI usage item left out, nested repeats once)"
else
    fail "license-conflict totals differ between the web UI, the risk report and the gate"
fi
# The same totals, server against jq, for the shapes where the two walks could
# part: a scanned artifact holding a package that a top-level one repeats, a
# nested copy dropped as a duplicate that holds files, a layer root, and a
# model as the document's own component; in every mode a run can have.
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os, json, subprocess
root = sys.argv[1]
sys.path.insert(0, os.path.join(root, "docker", "web"))
import server
jq = open(os.path.join(root, "docker", "lib", "source-project.jq")).read()
ST = [{"name": "bomlens:scan-target", "value": "true"}]
LR = [{"name": "bomlens:layerRoot", "value": "true"}]
SP = [{"name": "bomlens:source-project", "value": "true"}]
def c(name, typ="library", props=None, kids=None, ref=None):
    d = {"bom-ref": ref or name, "name": name, "version": "1", "type": typ, "properties": list(props or [])}
    if kids is not None:
        d["components"] = kids
    return d
docs = {
  "target_top": {"components": [c("T", "firmware", ST, [c("p"), c("tf", "file")]), c("p")]},
  "dup_holder": {"components": [c("h", kids=[c("q")]), c("m", kids=[c("h", kids=[c("q"), c("qf", "file")])])]},
  "layer": {"components": [c("vendor-fw", "firmware", LR, [c("in")]), c("x")]},
  "rootnest": {"metadata": {"component": c("acme/m", "machine-learning-model", kids=[c("lib")], ref="m")},
               "components": [c("m-again", ref="m", kids=[c("k")]), c("d", "data")]},
  "project": {"components": [c("proj", "application", SP, [c("a", kids=[c("af", "file")])]), c("a")]},
}
bad = []
for name, doc in docs.items():
    for mode in ("ANALYZE", "SOURCE", "IMAGE", "FIRMWARE", "MERGE"):
        run = "pk%s%s_1.0" % (name.replace("_", ""), mode.lower())
        d = os.path.join(os.environ["SBOM_OUTPUT_DIR"], run)
        os.makedirs(d, exist_ok=True)
        full = json.loads(json.dumps(doc)); full["bomFormat"] = "CycloneDX"
        md = full.setdefault("metadata", {}); md.setdefault("component", c("prod", "application"))
        md["component"].setdefault("licenses", [{"license": {"id": "Apache-2.0"}}])
        def flag(x):
            if isinstance(x, dict):
                x["properties"] += [{"name": "bomlens:malicious", "value": "true"},
                                    {"name": "bomlens:licenseConflict", "value": "incompatible"}]
                for k in x.get("components", []):
                    flag(k)
        for x in full["components"]:
            flag(x)
        if name == "rootnest":
            flag(md["component"])
        f = os.path.join(d, run + "_bom.json")
        json.dump(full, open(f, "w"))
        server.write_scanmeta(d, {"source": "folder", "mode": mode})
        server.record_file_mode(server.run_file(os.path.basename(d), "_bom.json"), mode)
        s = server.sbom_summary(run)
        got = [s.get("maliciousCount", 0), s["conflictCounts"]["incompatible"]]
        q = '[sp_every_package] as $p | [[$p[] | select(any(.properties[]?; .name == "bomlens:malicious"))] | length, [$p[] | select(any(.properties[]?; .name == "bomlens:licenseConflict" and .value == "incompatible"))] | length]'
        out = subprocess.run(["jq", "-c", jq + "\n" + q, f], env=dict(os.environ, MODE=mode), capture_output=True, text=True).stdout
        if json.loads(out) != got:
            bad.append((name, mode, out.strip(), got))
assert not bad, bad
PY
then
    pass "the server and the jq walk count the same packages in every mode (artifact holding a repeat, dropped duplicate with files, layer root, model root, project)"
else
    fail "server and jq package totals differ"
fi
# A layer root has no row of its own, yet its verdicts are in the totals: the
# summary names it (layerRootFindings). A file held by a copy that was left out
# as a repeat is named on the row that was kept.
mkdir -p "$OUT/lrfind_1.0" "$OUT/dupfile_1.0" "$OUT/deepfile_1.0" "$OUT/tworows_1.0" "$OUT/flatdup_1.0"
cat > "$OUT/lrfind_1.0/lrfind_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","metadata":{"component":{"name":"prod","version":"1","type":"application","licenses":[{"license":{"id":"Apache-2.0"}}]}},
 "components":[
  {"bom-ref":"L1","name":"vendor-fw","version":"2","purl":"pkg:generic/vendor-fw@2","type":"firmware",
   "properties":[{"name":"bomlens:layerRoot","value":"true"},{"name":"bomlens:malicious","value":"true"},{"name":"bomlens:licenseConflict","value":"incompatible"}],
   "components":[{"bom-ref":"k","name":"kern","version":"5","type":"library","properties":[{"name":"bomlens:licenseConflict","value":"compatible"}]}]},
  {"bom-ref":"L2","name":"clean-app","version":"1","type":"application",
   "properties":[{"name":"bomlens:layerRoot","value":"true"},{"name":"bomlens:licenseConflict","value":"compatible"}]}]}
JSON
cat > "$OUT/dupfile_1.0/dupfile_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","components":[
  {"bom-ref":"p","name":"p","version":"1","type":"library","components":[{"bom-ref":"q","name":"q","version":"1","type":"library"}]},
  {"bom-ref":"h","name":"h","version":"1","type":"library","components":[
    {"bom-ref":"p","name":"p","version":"1","type":"library","components":[
      {"bom-ref":"q","name":"q","version":"1","type":"library"},
      {"bom-ref":"qf","name":"qf","version":"1","type":"file","properties":[{"name":"bomlens:malicious","value":"true"},{"name":"bomlens:licenseConflict","value":"incompatible"}]}]}]}]}
JSON
# A file under a component that is listed on its own, inside a dropped copy, is
# named on that component's row only; and a bom-ref two layer roots hold is
# listed once, with the dropped copy's files named on that row.
cat > "$OUT/deepfile_1.0/deepfile_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","components":[
  {"bom-ref":"p","name":"p","version":"1","type":"library"},
  {"bom-ref":"h","name":"h","version":"1","type":"library","components":[
    {"bom-ref":"p","name":"p","version":"1","type":"library","components":[
      {"bom-ref":"q","name":"q","version":"1","type":"library","components":[
        {"bom-ref":"qf2","name":"qf2","version":"1","type":"file","properties":[{"name":"bomlens:malicious","value":"true"}]}]},
      {"bom-ref":"pf","name":"pf","version":"1","type":"file","properties":[{"name":"bomlens:malicious","value":"true"}]}]}]}]}
JSON
cat > "$OUT/flatdup_1.0/flatdup_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","components":[
  {"bom-ref":"p","name":"p","version":"1","type":"library","properties":[{"name":"bomlens:malicious","value":"true"}]},
  {"bom-ref":"L","name":"L","version":"1","type":"application","properties":[{"name":"bomlens:layerRoot","value":"true"}],"components":[
    {"bom-ref":"p","name":"p","version":"1","type":"library","properties":[{"name":"bomlens:malicious","value":"true"}],"components":[
      {"bom-ref":"q","name":"q","version":"1","type":"library","properties":[{"name":"bomlens:malicious","value":"true"}]},
      {"bom-ref":"qf","name":"qf","version":"1","type":"file","properties":[{"name":"bomlens:malicious","value":"true"}]}]}]}]}
JSON
cat > "$OUT/tworows_1.0/tworows_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","components":[
  {"bom-ref":"L1","name":"a","version":"1","type":"application","properties":[{"name":"bomlens:layerRoot","value":"true"}],"components":[
    {"bom-ref":"p","name":"p","version":"1","type":"library"},
    {"bom-ref":"h","name":"h","version":"1","type":"library","components":[
      {"bom-ref":"p","name":"p","version":"1","type":"library","components":[
        {"bom-ref":"pf","name":"pf","version":"1","type":"file","properties":[{"name":"bomlens:malicious","value":"true"}]}]}]}]},
  {"bom-ref":"L2","name":"b","version":"1","type":"application","properties":[{"name":"bomlens:layerRoot","value":"true"}],"components":[
    {"bom-ref":"p","name":"p","version":"1","type":"library"}]}]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
server.write_scanmeta(os.path.join(os.environ["SBOM_OUTPUT_DIR"], "lrfind_1.0"), {"source": "sbom-merge", "mode": "MERGE"})
server.record_file_mode(server.run_file(os.path.basename(os.path.join(os.environ["SBOM_OUTPUT_DIR"], "lrfind_1.0")), "_bom.json"), "MERGE")
s = server.sbom_summary("lrfind_1.0")
assert s["maliciousCount"] == 1 and s["conflictCounts"]["incompatible"] == 1, s
assert s["layerRootFindings"] == [{"name": "vendor-fw", "version": "2", "purl": "pkg:generic/vendor-fw@2",
                                    "malicious": True, "licenseConflict": "incompatible"}], s["layerRootFindings"]
# A run that did not write the mark has no layer roots to name.
server.write_scanmeta(os.path.join(os.environ["SBOM_OUTPUT_DIR"], "lrfind_1.0"), {"source": "sbom", "mode": "ANALYZE"})
server.record_file_mode(server.run_file(os.path.basename(os.path.join(os.environ["SBOM_OUTPUT_DIR"], "lrfind_1.0")), "_bom.json"), "ANALYZE")
assert "layerRootFindings" not in server.sbom_summary("lrfind_1.0")
d = server.sbom_summary("dupfile_1.0")
rows = {r["name"]: r for r in d["componentList"]}
assert d["maliciousCount"] == 1, d
assert rows["p"]["nestedMalicious"] == ["qf@1"], rows["p"]
assert [e["name"] for e in rows["p"]["nestedLicenseConflict"]] == ["qf"], rows["p"]
server.write_scanmeta(os.path.join(os.environ["SBOM_OUTPUT_DIR"], "tworows_1.0"), {"source": "sbom-merge", "mode": "MERGE"})
server.record_file_mode(server.run_file(os.path.basename(os.path.join(os.environ["SBOM_OUTPUT_DIR"], "tworows_1.0")), "_bom.json"), "MERGE")
tw = server.sbom_summary("tworows_1.0")
prow = [r for r in tw["componentList"] if r["name"] == "p"]
assert len(prow) == 1 and prow[0].get("nestedMalicious") == ["pf@1"], prow
server.write_scanmeta(os.path.join(os.environ["SBOM_OUTPUT_DIR"], "flatdup_1.0"), {"source": "sbom-merge", "mode": "MERGE"})
server.record_file_mode(server.run_file(os.path.basename(os.path.join(os.environ["SBOM_OUTPUT_DIR"], "flatdup_1.0")), "_bom.json"), "MERGE")
fd = server.sbom_summary("flatdup_1.0")
named = [r.get("nestedMalicious") for r in fd["componentList"] if r["name"] == "p"]
assert fd["maliciousCount"] == 3 and sum(len(n or []) for n in named) == 1, (fd["maliciousCount"], named)
dp = server.sbom_summary("deepfile_1.0")
rows = {r["name"]: r for r in dp["componentList"]}
assert dp["maliciousCount"] == 2, dp
assert rows["p"].get("nestedMalicious") == ["pf@1"], rows["p"]
assert rows["q"].get("nestedMalicious") == ["qf2@1"], rows["q"]
PY
then
    pass "a merge's layer roots with a finding are named in the summary, and the files of a dropped duplicate are named on the row kept"
else
    fail "layerRootFindings or the dropped duplicate's files"
fi
echo "== AI usage listed apart from components (sbom_summary) =="
# The fixture is the SBOM build-prep.sh's AI usage pass makes from the recorded
# cdxgen output for tests/fixtures/ai-usage (see tests/test-ai-usage.sh): two
# pypi packages plus models, an AI service, MCP servers and configurations,
# and instruction files, all marked bomlens:ai:usage. Those must not be rows,
# must not count as components, and must not make the scan an AI model scan.
mkdir -p "$OUT/aiuse_1.0" "$OUT/aiuseno_1.0"
cp "$ROOT_DIR/tests/fixtures/ai-usage-summary-bom.json" "$OUT/aiuse_1.0/aiuse_1.0_bom.json"
echo '{"bomFormat":"CycloneDX","components":[{"name":"a","version":"1","type":"library","purl":"pkg:npm/a@1"}]}' \
    > "$OUT/aiuseno_1.0/aiuseno_1.0_bom.json"
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
s = server.sbom_summary("aiuse_1.0")
names = sorted(r["name"] for r in s["componentList"])
assert names == ["openai", "transformers"], names
assert s["components"] == 2, s["components"]
assert not any(r["type"] == "machine-learning-model" for r in s["componentList"]), s["componentList"]
assert "assessCounts" not in s, s
u = s["aiUsage"]
assert "aiUsageTruncated" not in s, s
assert [(e["kind"], e["name"]) for e in u] == [
    ("model", "Llama-3.1-8B-Instruct"), ("model", "gpt-4o"),
    ("ai-service", "OpenAI API"),
    ("mcp-server", "docs"), ("mcp-server", "fs"), ("mcp-server", "github"),
    ("mcp-config", "mcp.json"), ("mcp-config", "mcp.json"),
    ("instruction-file", "AGENTS.md"), ("instruction-file", "copilot-instructions.md"),
    ("instruction-file", "style.mdc"),
], [(e["kind"], e["name"]) for e in u]
allowed = {"kind", "name", "purl", "provider", "scope", "path", "reviewReasons", "models", "detectedBy"}
for e in u:
    assert set(e) <= allowed, e
    assert e["scope"] in ("runtime", "development"), e
    assert isinstance(e["reviewReasons"], list), e
    assert ("models" in e) == (e["kind"] == "ai-service"), e
gpt = u[1]
assert gpt == {"kind": "model", "name": "gpt-4o", "purl": "pkg:generic/openai/gpt-4o",
               "provider": "openai", "scope": "runtime", "path": "src/app.py#L14",
               "reviewReasons": []}, gpt
svc = u[2]
assert svc == {"kind": "ai-service", "name": "OpenAI API", "provider": "openai",
               "scope": "runtime", "reviewReasons": [], "models": ["gpt-4o"]}, svc
mcp = {e["name"]: e for e in u if e["kind"] == "mcp-server"}
assert mcp["fs"]["reviewReasons"] == ["broad-filesystem-access"], mcp["fs"]
assert mcp["fs"]["path"] == ".vscode/mcp.json", mcp["fs"]
assert mcp["github"]["reviewReasons"] == ["unpinned-package"], mcp["github"]
assert mcp["docs"]["reviewReasons"] == ["unencrypted-transport"], mcp["docs"]
assert "provider" not in mcp["fs"], mcp["fs"]
inst = {e["name"]: e for e in u if e["kind"] == "instruction-file"}
assert inst["style.mdc"]["path"] == ".cursor/rules/style.mdc", inst["style.mdc"]
assert inst["style.mdc"]["detectedBy"] == "bomlens", inst["style.mdc"]
assert "detectedBy" not in inst["AGENTS.md"], inst["AGENTS.md"]
# No other property value reaches the summary (endpoints, commands, env).
import json
blob = json.dumps(u)
assert "docs.example.com" not in blob and "npx" not in blob, blob
# The Recent list counts and labels the scan the same way.
row = next(r for r in server.list_scans() if r["id"] == "aiuse_1.0")
assert row["components"] == 2 and row["isAiScan"] is False, row
assert "aiUsage" not in server.sbom_summary("aiuseno_1.0")
PY
then
    pass "AI usage kept out of componentList and counts, listed in aiUsage (shape, order, reasons, models)"
else
    fail "AI usage summary produced wrong values (see assertion above)"
fi

echo "== AI usage models carry the hub lookup facts (sbom_summary) =="
mkdir -p "$OUT/aires_1.0"
cp "$ROOT_DIR/tests/fixtures/ai-usage-resolved-bom.json" "$OUT/aires_1.0/aires_1.0_bom.json"
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
s = server.sbom_summary("aires_1.0")
models = {e["name"]: e for e in s["aiUsage"] if e["kind"] == "model"}
llama = models["Llama-3.1-8B-Instruct"]
assert llama["resolved"] == "huggingface", llama
assert llama["license"] == "llama3.1", llama
assert llama["gated"] == "manual", llama
assert llama["weightFormats"] == ["bin", "safetensors"], llama
assert llama["pickleFiles"] == 1, llama
assert llama["lineage"] == "meta-llama/Llama-3.1-8B:llama3.1 > acme/loop-a:apache-2.0", llama
assert llama["verdict"] == "conditional", llama
assert llama["hubUrl"] == "https://huggingface.co/meta-llama/Llama-3.1-8B-Instruct", llama
assert "resolvedStatus" not in llama, llama
gone = models["gone"]
assert gone["resolved"] == "unreadable" and gone["resolvedStatus"] == 404, gone
assert "verdict" not in gone and "license" not in gone, gone
new = {"resolved", "resolvedStatus", "license", "gated", "weightFormats", "pickleFiles",
       "lineage", "verdict", "modelSbom", "hubUrl", "modelSbomLink"}
assert not (set(models["gpt-4o"]) & new), models["gpt-4o"]
assert not any(set(e) & new for e in s["aiUsage"] if e["kind"] != "model"), s["aiUsage"]
# Usage models are not packages: not rows, not counted, not in any assessment KPI.
names = [r["name"] for r in s["componentList"]]
assert not ({"gpt-4o", "Llama-3.1-8B-Instruct", "gone"} & set(names)), names
assert s["components"] == 2, s["components"]
assert "assessCounts" not in s, s
PY
then
    pass "AI usage models carry resolved/license/gated/weights/lineage/verdict/hubUrl, kept out of componentList and KPIs"
else
    fail "AI usage hub lookup facts wrong (see assertion above)"
fi
echo "== version currency surfaced + counted (sbom_summary) =="
# enrich-eol.sh writes bomlens:currency:* (offline, behind latest patch in cycle);
# enrich-staleness.py (opt-in) writes bomlens:staleness:* (deps.dev absolute). The
# summary surfaces both per-row (outdated/latestVersion/releasesBehind/lastReleased)
# and counts outdatedCount. deps.dev latest wins over the in-cycle patch.
cat > "$OUT/cur_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX",
 "components":[
   {"name":"boot","version":"3.2.0","type":"library","purl":"pkg:maven/x/boot@3.2.0",
    "properties":[{"name":"bomlens:currency:outdated","value":"true"},{"name":"bomlens:currency:latestPatch","value":"3.2.12"},
                  {"name":"bomlens:staleness:latest","value":"4.1.0"},{"name":"bomlens:staleness:releasesBehind","value":"82"},
                  {"name":"bomlens:staleness:lastReleased","value":"2026-06-10T00:00:00Z"}]},
   {"name":"fresh","version":"1.0","type":"library","purl":"pkg:npm/fresh@1.0",
    "properties":[{"name":"bomlens:currency:outdated","value":"false"},{"name":"bomlens:currency:latestPatch","value":"1.0"}]},
   {"name":"plain","version":"1.0","type":"library","purl":"pkg:npm/plain@1.0"}
 ]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
s = server.sbom_summary("cur_1.0")
assert s["outdatedCount"] == 1, s                       # boot outdated; fresh is current
rows = {r["name"]: r for r in s["componentList"]}
assert rows["boot"]["outdated"] == "true", rows["boot"]
assert rows["boot"]["latestVersion"] == "4.1.0", rows["boot"]   # deps.dev wins over in-cycle
assert rows["boot"]["releasesBehind"] == 82, rows["boot"]
assert rows["boot"]["lastReleased"] == "2026-06-10T00:00:00Z", rows["boot"]
assert rows["fresh"]["outdated"] == "false", rows["fresh"]
assert rows["fresh"]["latestVersion"] == "1.0", rows["fresh"]   # offline latestPatch when no deps.dev
assert "releasesBehind" not in rows["fresh"], rows["fresh"]     # offline tier has no behind count
assert "outdated" not in rows["plain"], rows["plain"]           # unmapped -> no currency
PY
then
    pass "currency surfaced per-row + outdatedCount (offline + deps.dev, deps.dev latest wins)"
else
    fail "currency summary produced wrong values (see assertion above)"
fi
echo "== kernel advisories are counted apart from the severity figures =="

# A rootfs carries one kernel, and an old one carries thousands of advisories
# (measured: 5,262 and 5,032 on two consumer routers). Nearly all are for
# subsystems that image never compiled in, and the SBOM cannot tell which. Mixed
# into the totals they make a device with two real criticals read like one with
# two thousand, so they are reported on their own line instead.
cat > "$OUT/kern_1.0_security.json" <<'JSON'
{"Results":[{"Vulnerabilities":[
  {"VulnerabilityID":"CVE-K1","Severity":"CRITICAL","PkgName":"linux_kernel","InstalledVersion":"2.6.19"},
  {"VulnerabilityID":"CVE-K2","Severity":"HIGH","PkgName":"kernel","InstalledVersion":"4.4.153"},
  {"VulnerabilityID":"CVE-K3","Severity":"HIGH","PkgName":"linux-kernel","InstalledVersion":"4.4.153"},
  {"VulnerabilityID":"CVE-R1","Severity":"CRITICAL","PkgName":"openssl","InstalledVersion":"1.0.2"},
  {"VulnerabilityID":"CVE-R2","Severity":"LOW","PkgName":"linux-pam","InstalledVersion":"1.3"}
]}]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
sm = server.security_summary("kern_1.0")
# The three kernel rows are counted on their own and are out of the figures.
assert sm["kernelCount"] == 3, sm
assert sm["CRITICAL"] == 1 and sm["HIGH"] == 0 and sm["LOW"] == 1, sm
assert sm["TOTAL"] == 2, sm
ids = {v["id"] for v in sm["vulnerabilities"]}
assert ids == {"CVE-R1", "CVE-R2"}, ids
# A name that merely starts with "linux" is not the kernel — linux-pam is a real
# component with its own advisories and must stay in the table.
assert any(v["pkg"] == "linux-pam" for v in sm["vulnerabilities"]), sm["vulnerabilities"]
# No kernel rows means no extra field, so the shape does not change for the
# overwhelming majority of scans.
import json, pathlib
out = pathlib.Path(os.environ["SBOM_OUTPUT_DIR"])
(out / "nokern_1.0_security.json").write_text(json.dumps(
    {"Results": [{"Vulnerabilities": [
        {"VulnerabilityID": "CVE-X", "Severity": "LOW", "PkgName": "zlib",
         "InstalledVersion": "1.2"}]}]}))
sm2 = server.security_summary("nokern_1.0")
assert "kernelCount" not in sm2, sm2
PY
then
    pass "kernel advisories are counted apart and other linux-* packages are not"
else
    fail "kernel advisory separation is wrong (see assertion above)"
fi
rm -f "$OUT"/kern_1.0_* "$OUT"/nokern_1.0_*

echo "== a finding on two copies of one purl is counted once (security_summary, risk index) =="
# Two components that share a purl under different bom-refs: Trivy reports each
# vulnerability once per copy. The report's FINDINGS dedupes by (purl, CVE), so
# the totals, the rows and the per-component counts must match it.
cat > "$OUT/dup_1.0_security.json" <<'JSON'
{"Results":[
 {"Target":"requests-a","Vulnerabilities":[
  {"VulnerabilityID":"CVE-2018-18074","Severity":"HIGH","PkgName":"requests","InstalledVersion":"2.0.0",
   "PkgIdentifier":{"PURL":"pkg:pypi/requests@2.0.0","BOMRef":"requests-copy-a"}}]},
 {"Target":"requests-b","Vulnerabilities":[
  {"VulnerabilityID":"CVE-2018-18074","Severity":"HIGH","PkgName":"requests","InstalledVersion":"2.0.0",
   "PkgIdentifier":{"PURL":"pkg:pypi/requests@2.0.0","BOMRef":"requests-copy-b"}}]}
]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
sm = server.security_summary("dup_1.0")
assert sm["HIGH"] == 1 and sm["TOTAL"] == 1, sm
rows = [v for v in sm["vulnerabilities"] if v["id"] == "CVE-2018-18074"]
assert len(rows) == 1, rows
by_purl, by_nv = server._component_risk_index("dup_1.0")
assert by_purl["pkg:pypi/requests@2.0.0"]["count"] == 1, by_purl
assert by_nv[("requests", "2.0.0")]["count"] == 1, by_nv
PY
then
    pass "a CVE reported on two copies of one purl is counted once, as in the report"
else
    fail "a CVE on two copies of one purl is counted twice (see assertion above)"
fi
rm -f "$OUT"/dup_1.0_*

echo "== security_summary carries the direct dependency behind each finding =="
cat > "$OUT/intro_1.0_security.json" <<'JSON'
{"IntroducedBy":{"State":"ok","Max":3},"Results":[{"Vulnerabilities":[
  {"VulnerabilityID":"CVE-I1","Severity":"HIGH","PkgName":"tomcat-embed-core","InstalledVersion":"10.1.1",
   "PkgIdentifier":{"PURL":"pkg:maven/org.apache.tomcat.embed/tomcat-embed-core@10.1.1"},
   "introducedBy":[{"name":"spring-boot-starter-web","version":"3.2.0","purl":"pkg:maven/x/y@1","direct":false},
                   {"name":"b","version":"","direct":true},{"name":"c"},{"name":"d"},"junk",{"version":"9"}]},
  {"VulnerabilityID":"CVE-I2","Severity":"LOW","PkgName":"rake","InstalledVersion":"13.0",
   "PkgIdentifier":{"PURL":"pkg:gem/rake@13.0"}}
]}]}
JSON
cat > "$OUT/intro_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
 {"name":"rake","version":"13.0","purl":"pkg:gem/rake@13.0","properties":[{"name":"bomlens:dependency-role","value":"build-tool"}]},
 {"name":"tomcat-embed-core","version":"10.1.1","purl":"pkg:maven/org.apache.tomcat.embed/tomcat-embed-core@10.1.1"}]}
JSON
cat > "$OUT/nograph_1.0_security.json" <<'JSON'
{"IntroducedBy":{"State":"no-graph","Max":3},"Results":[{"Vulnerabilities":[
  {"VulnerabilityID":"CVE-N1","Severity":"LOW","PkgName":"zlib","InstalledVersion":"1.2"}]}]}
JSON
cat > "$OUT/oldrep_1.0_security.json" <<'JSON'
{"Results":[{"Vulnerabilities":[
  {"VulnerabilityID":"CVE-O1","Severity":"LOW","PkgName":"zlib","InstalledVersion":"1.2"}]}]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
sm = server.security_summary("intro_1.0")
rows = {v["id"]: v for v in sm["vulnerabilities"]}
by = rows["CVE-I1"]["introducedBy"]
# At most three, reduced to name, version and direct; entries without a name are dropped.
assert [e["name"] for e in by] == ["spring-boot-starter-web", "b", "c"], by
assert by[0] == {"name": "spring-boot-starter-web", "version": "3.2.0"}, by[0]
assert by[1] == {"name": "b", "direct": True}, by[1]
assert "purl" not in by[0], by[0]
assert "introducedBy" not in rows["CVE-I2"], rows["CVE-I2"]
assert sm["introducedByState"] == "ok", sm.get("introducedByState")
# The gem the SBOM marks as build tooling is tagged; the app dependency is not.
assert rows["CVE-I2"].get("buildTool") is True, rows["CVE-I2"]
assert "buildTool" not in rows["CVE-I1"], rows["CVE-I1"]
ng = server.security_summary("nograph_1.0")
assert ng["introducedByState"] == "no-graph", ng
assert "introducedBy" not in ng["vulnerabilities"][0] and "buildTool" not in ng["vulnerabilities"][0]
# A report from before the trace carries no state at all.
assert "introducedByState" not in server.security_summary("oldrep_1.0")
# An unknown state is not passed through.
import json, pathlib
out = pathlib.Path(os.environ["SBOM_OUTPUT_DIR"])
(out / "badstate_1.0_security.json").write_text(json.dumps({"IntroducedBy": {"State": "<script>"}, "Results": []}))
assert "introducedByState" not in server.security_summary("badstate_1.0")
PY
then
    pass "security_summary reports introducedBy, its state and the build-tool tag, defensively"
else
    fail "security_summary introducedBy handling is wrong (see assertion above)"
fi
rm -f "$OUT"/intro_1.0_* "$OUT"/nograph_1.0_* "$OUT"/oldrep_1.0_* "$OUT"/badstate_1.0_*

echo "== pull failure classes and the completeness artifact =="
if python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
c = server.classify_pull_failure
assert c("Error response from daemon: manifest unknown: manifest unknown") == "notfound"
assert c("manifest for ghcr.io/x/y:9 not found: manifest unknown") == "notfound"
# The daemon's one sentence for "missing or refused" stays an auth failure, and a
# refusal next to a "not found" is still a refusal.
assert c("pull access denied for x, repository does not exist or may require 'docker login'") == "auth"
assert c("unauthorized: authentication required\nmanifest unknown") == "auth"
assert c("dial tcp: lookup registry.example.com: no such host") == "dns"
# The scanner's "could not be reached" line: a missing host stays a host
# problem, a refused connection says the registry could not be reached.
_u = "[ERROR] syft could not read the image registry:r.example/a:1: the registry could not be reached. Check the registry host."
assert server.summarize_image_error_block(_u + "\ndial tcp: lookup r.example: no such host").endswith("the registry host could not be found.")
assert server.summarize_image_error_block(_u + "\nconnect: connection refused").endswith("the registry could not be reached.")
_t = "[ERROR] syft could not read the image registry:r.example/a:1: the registry's TLS certificate is not trusted. Behind a proxy that inspects TLS, give the CA bundle in BOMLENS_EXTRA_CA_CERTS."
assert server.summarize_image_error_block(_t + "\nx509: certificate signed by unknown authority").endswith("a proxy or certificate check blocked the connection.")
assert "x_1.0_completeness.json".endswith(server.ARTIFACT_SUFFIXES)
assert "SBOM_FILE_EMPTY" in server.KNOWN_ERROR_CODES and "SBOM_JSON_TRUNCATED" in server.KNOWN_ERROR_CODES and "SBOM_NOT_RECOGNIZED" in server.KNOWN_ERROR_CODES
PY
then
    pass "classify_pull_failure separates a missing image from a refused login; _completeness.json is a listed artifact"
else
    fail "pull failure classes or the completeness artifact are wrong (see assertion above)"
fi

echo "== EPSS / KEV enrichment join (security_summary) =="
# The raw _security.json has no EPSS/KEV; scan-security.sh writes them as a
# sidecar map. security_summary must join them onto the matching CVE rows.
cat > "$OUT/sec_1.0_security.json" <<'JSON'
{"Results":[{"Vulnerabilities":[
  {"VulnerabilityID":"CVE-1","Severity":"CRITICAL","PkgName":"openssl","InstalledVersion":"3.0"},
  {"VulnerabilityID":"CVE-2","Severity":"LOW","PkgName":"zlib","InstalledVersion":"1.2"}
]}]}
JSON
cat > "$OUT/sec_1.0_security_epss.json" <<'JSON'
{"CVE-1":{"epss":0.97,"kev":true},"CVE-2":{"epss":0.001,"kev":false}}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
vulns = {x["id"]: x for x in server.security_summary("sec_1.0")["vulnerabilities"]}
assert vulns["CVE-1"]["epss"] == 0.97, vulns["CVE-1"]
assert vulns["CVE-1"]["kev"] is True, vulns["CVE-1"]
assert vulns["CVE-2"]["epss"] == 0.001, vulns["CVE-2"]
assert "kev" not in vulns["CVE-2"], vulns["CVE-2"]   # kev false -> omitted
PY
then
    pass "EPSS/KEV joined onto vulnerabilities from the sidecar map"
else
    fail "EPSS/KEV join is wrong"
fi
rm -f "$OUT"/sec_1.0_*

echo "== Status / NVD severity / publish date (security_summary) =="
# Status (fix availability), VendorSeverity.nvd (a second rating axis) and
# PublishedDate are only sometimes present on a finding; each must be joined
# onto the row when present and omitted entirely when not.
cat > "$OUT/sev_1.0_security.json" <<'JSON'
{"Results":[{"Vulnerabilities":[
  {"VulnerabilityID":"CVE-1","Severity":"CRITICAL","PkgName":"openssl","InstalledVersion":"3.0",
   "Status":"affected","VendorSeverity":{"nvd":3},"PublishedDate":"2024-01-02T00:00:00Z"},
  {"VulnerabilityID":"CVE-2","Severity":"LOW","PkgName":"zlib","InstalledVersion":"1.2"}
]}]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
vulns = {x["id"]: x for x in server.security_summary("sev_1.0")["vulnerabilities"]}
assert vulns["CVE-1"]["status"] == "affected", vulns["CVE-1"]
assert vulns["CVE-1"]["nvdSeverity"] == "HIGH", vulns["CVE-1"]
assert vulns["CVE-1"]["publishedDate"] == "2024-01-02T00:00:00Z", vulns["CVE-1"]
for k in ("status", "nvdSeverity", "publishedDate"):
    assert k not in vulns["CVE-2"], (k, vulns["CVE-2"])
PY
then
    pass "status/nvdSeverity/publishedDate joined when present, omitted when not"
else
    fail "status/nvdSeverity/publishedDate handling is wrong"
fi
rm -f "$OUT"/sev_1.0_*

echo "== scanError exposure (security_summary) =="
# scan-security.sh stamps ScanError when the engine run fails; the summary must
# surface it so the UI can tell "scan failed" from a clean 0-findings result,
# and must omit it on a normal report.
cat > "$OUT/serr_1.0_security.json" <<'JSON'
{"Results":[],"ScanError":{"Engine":"Trivy","Message":"CycloneDX decode error: invalid specification version"}}
JSON
cat > "$OUT/sok_1.0_security.json" <<'JSON'
{"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-1","Severity":"LOW","PkgName":"libfoo","InstalledVersion":"1.0"}]}]}
JSON
cat > "$OUT/sos_1.0_security.json" <<'JSON'
{"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-1","Severity":"LOW","PkgName":"libfoo","InstalledVersion":"1.0"}]}],"ScanError":{"Engine":"Trivy","Scope":"os-packages","NotChecked":3,"Message":"Operating-system packages (3) were not checked for vulnerabilities"}}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
s = server.security_summary("serr_1.0")
assert s["TOTAL"] == 0, s
assert "invalid specification version" in s["scanError"], s
ok = server.security_summary("sok_1.0")
assert "scanError" not in ok, ok
assert "scanErrorScope" not in s and "scanErrorScope" not in ok, (s, ok)
part = server.security_summary("sos_1.0")
assert part["TOTAL"] == 1 and "not checked" in part["scanError"], part
assert part["scanErrorScope"] == "os-packages", part
PY
then
    pass "scanError surfaced on failure, absent on a clean report, scoped when only OS packages went unchecked"
else
    fail "scanError exposure is wrong"
fi
rm -f "$OUT"/serr_1.0_* "$OUT"/sok_1.0_* "$OUT"/sos_1.0_*

echo "== uncheckedComponents exposure (security_summary) =="
# scan-security.sh records components no vulnerability check could reach as
# UncheckedComponents. A report with zero findings but unchecked components
# must carry them so the UI never calls it clean; both keys are omitted when
# the block is absent, empty or malformed.
cat > "$OUT/unchk_1.0_security.json" <<'JSON'
{"Results":[],"UncheckedComponents":{"Count":3,"Components":[
 {"Name":"busybox","Version":"","PURL":"","Reason":"no-version"},
 {"Name":"libvendor","Version":"2.1","PURL":"pkg:generic/libvendor@2.1","Reason":"no-identifier"},
 {"Name":"","Version":"1","Reason":"no-version"},
 "junk"]}}
JSON
cat > "$OUT/unchk0_1.0_security.json" <<'JSON'
{"Results":[],"UncheckedComponents":{"Count":0,"Components":[]}}
JSON
cat > "$OUT/unchkbad_1.0_security.json" <<'JSON'
{"Results":[],"UncheckedComponents":"oops"}
JSON
cat > "$OUT/unchknone_1.0_security.json" <<'JSON'
{"Results":[]}
JSON
cat > "$OUT/unchkcap_1.0_security.json" <<'JSON'
{"Results":[],"UncheckedComponents":{"Count":1,"Components":[]}}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os, json
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
# A long list is capped at MAX_UNCHECKED_ROWS but the count is kept.
n = server.MAX_UNCHECKED_ROWS + 5
big = {"Results": [], "UncheckedComponents": {"Count": n, "Components": [
    {"Name": "c%d" % i, "Version": "", "PURL": "", "Reason": "no-version"} for i in range(n)]}}
with open(os.path.join(os.environ["SBOM_OUTPUT_DIR"], "unchkbig_1.0_security.json"), "w") as f:
    json.dump(big, f)
s = server.security_summary("unchk_1.0")
assert s["TOTAL"] == 0, s
assert s["uncheckedCount"] == 3, s
rows = s["uncheckedComponents"]
assert rows == [
    {"name": "busybox", "version": "", "reason": "no-version"},
    {"name": "libvendor", "version": "2.1", "reason": "no-identifier", "purl": "pkg:generic/libvendor@2.1"},
], rows
for rid in ("unchk0_1.0", "unchkbad_1.0", "unchknone_1.0"):
    o = server.security_summary(rid)
    assert "uncheckedCount" not in o and "uncheckedComponents" not in o, (rid, o)
c = server.security_summary("unchkcap_1.0")
assert c["uncheckedCount"] == 1 and c["uncheckedComponents"] == [], c
b = server.security_summary("unchkbig_1.0")
assert b["uncheckedCount"] == n and len(b["uncheckedComponents"]) == server.MAX_UNCHECKED_ROWS, b["uncheckedCount"]
PY
then
    pass "uncheckedCount/uncheckedComponents surfaced, normalized and capped; absent when none"
else
    fail "uncheckedComponents exposure is wrong"
fi
rm -f "$OUT"/unchk*_1.0_*

echo "== Go reachability: findings judged not reachable are listed apart and not counted =="
# scan-security.sh marks each finding govulncheck judged with
# "bomlens:reachability" and adds a Reachability summary. not_affected ones
# leave the severity figures (as in the generated report) and are listed in
# notReachable; a reached one stays in the table with its judgement.
cat > "$OUT/rch_1.0_security.json" <<'JSON'
{"Results":[{"Vulnerabilities":[
  {"VulnerabilityID":"CVE-2022-32149","Severity":"HIGH","PkgName":"golang.org/x/text","InstalledVersion":"v0.3.7",
   "PkgIdentifier":{"PURL":"pkg:golang/golang.org/x/text@v0.3.7"},
   "bomlens:reachability":{"state":"exploitable","detail":"govulncheck (source, call graph): an affected function is called: main.main -> language.ParseAcceptLanguage","level":"symbol","engine":"govulncheck","mode":"source"}},
  {"VulnerabilityID":"CVE-2026-56852","Severity":"CRITICAL","PkgName":"golang.org/x/text","InstalledVersion":"v0.3.7",
   "PkgIdentifier":{"PURL":"pkg:golang/golang.org/x/text@v0.3.7"},
   "bomlens:reachability":{"state":"not_affected","justification":"code_not_present","detail":"govulncheck (source): the module is required, but no affected package (golang.org/x/text/unicode/norm) is in the build","level":"module","engine":"govulncheck","mode":"source"}},
  {"VulnerabilityID":"CVE-2026-1","Severity":"LOW","PkgName":"golang.org/x/text","InstalledVersion":"v0.3.7",
   "PkgIdentifier":{"PURL":"pkg:golang/golang.org/x/text@v0.3.7"},
   "bomlens:reachability":{"state":"not_affected","justification":"code_not_reachable","detail":"govulncheck (source, call graph): package golang.org/x/text/language is imported, but no call path reaches an affected symbol (Parse)"}},
  {"VulnerabilityID":"CVE-2020-1111","Severity":"LOW","PkgName":"libfoo","InstalledVersion":"1.0","bomlens:reachability":"junk"}
]}],"Reachability":{"Engine":"govulncheck","Mode":"source","Document":"rch_1.0_reachability.cdx.json","NotAffected":2,"Exploitable":1}}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os, json, pathlib
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
sm = server.security_summary("rch_1.0")
assert sm["TOTAL"] == 2 and sm["HIGH"] == 1 and sm["LOW"] == 1 and sm["CRITICAL"] == 0, sm
assert sm["notReachableCount"] == 2, sm
assert [v["id"] for v in sm["vulnerabilities"]] == ["CVE-2022-32149", "CVE-2020-1111"], sm["vulnerabilities"]
reached = sm["vulnerabilities"][0]["reachability"]
assert reached["state"] == "exploitable" and "justification" not in reached and "ParseAcceptLanguage" in reached["detail"], reached
assert "reachability" not in sm["vulnerabilities"][1], sm["vulnerabilities"][1]   # malformed -> none
nr = {v["id"]: v["reachability"] for v in sm["notReachable"]}
assert nr["CVE-2026-56852"]["justification"] == "code_not_present", nr
assert nr["CVE-2026-1"]["justification"] == "code_not_reachable", nr
assert all(r["state"] == "not_affected" for r in nr.values()), nr
assert sm["reachability"] == {"engine": "govulncheck", "mode": "source",
                              "document": "rch_1.0_reachability.cdx.json"}, sm["reachability"]
# The component's risk follows the same rule: only the reached findings count.
by_purl, _ = server._component_risk_index("rch_1.0")
assert by_purl["pkg:golang/golang.org/x/text@v0.3.7"] == {"sev": "HIGH", "count": 1}, by_purl
# Without --reachability nothing changes shape.
out = pathlib.Path(os.environ["SBOM_OUTPUT_DIR"])
(out / "rch0_1.0_security.json").write_text(json.dumps({"Results": [{"Vulnerabilities": [
    {"VulnerabilityID": "CVE-X", "Severity": "LOW", "PkgName": "zlib", "InstalledVersion": "1.2"}]}]}))
sm0 = server.security_summary("rch0_1.0")
assert not ({"notReachableCount", "notReachable", "reachability"} & set(sm0)), sm0
assert "reachability" not in sm0["vulnerabilities"][0], sm0
assert "rch_1.0_reachability.cdx.json".endswith(server.ARTIFACT_SUFFIXES)
assert "reachability" in server._DIAG_OPTION_KEYS
PY
then
    pass "not-reachable findings: out of the figures and the component risk, listed with their judgement; _reachability.cdx.json listed"
else
    fail "reachability in the security summary is wrong (see assertion above)"
fi
echo "== version-unverified and other-language findings carry their marks =="
# scan-security.sh keeps both kinds of finding and counts them; the summary
# passes the two marks on to the table and changes no count.
cat > "$OUT/cav_1.0_security.json" <<'JSON'
{"Results":[{"Vulnerabilities":[
  {"VulnerabilityID":"CVE-2019-0210","Severity":"HIGH","PkgName":"org.apache.thrift:libthrift","InstalledVersion":"0.9.3",
   "PkgIdentifier":{"PURL":"pkg:maven/org.apache.thrift/libthrift@0.9.3"},"bomlens:cpeVersionUnverified":true,
   "bomlens:otherLanguage":{"advisory":"GHSA-jq7p-26h5-w78r","ecosystems":["Go"],"source":"GitHub Advisory Database","checked":"2026-12-08"}},
  {"VulnerabilityID":"CVE-2020-1","Severity":"LOW","PkgName":"zlib","InstalledVersion":"1.2","bomlens:cpeVersionUnverified":"yes",
   "bomlens:otherLanguage":{"advisory":"<script>","ecosystems":["Go"]}},
  {"VulnerabilityID":"CVE-2020-2","Severity":"LOW","PkgName":"zlib","InstalledVersion":"1.2"}
]}]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
sm = server.security_summary("cav_1.0")
assert sm["TOTAL"] == 3 and sm["HIGH"] == 1 and sm["LOW"] == 2, sm
rows = {v["id"]: v for v in sm["vulnerabilities"]}
marked = rows["CVE-2019-0210"]
assert marked["cpeVersionUnverified"] is True, marked
assert marked["otherLanguage"] == {"advisory": "GHSA-jq7p-26h5-w78r", "ecosystems": ["Go"],
                                   "source": "GitHub Advisory Database", "checked": "2026-12-08"}, marked
for rid in ("CVE-2020-1", "CVE-2020-2"):   # malformed or absent -> no mark
    assert "cpeVersionUnverified" not in rows[rid] and "otherLanguage" not in rows[rid], rows[rid]
PY
then
    pass "cpeVersionUnverified and otherLanguage passed to the table rows; counts unchanged; malformed marks dropped"
else
    fail "version-unverified / other-language marks in the security summary are wrong"
fi
rm -f "$OUT"/cav_1.0_*
rm -f "$OUT"/rch_1.0_* "$OUT"/rch0_1.0_*
echo "== advisories with no CVE and CVE aliases (security_summary) =="
# scan-security.sh moves a finding filed under a distribution advisory number with no CVE
# to the top-level Advisories list, and keeps an advisory number reported for a
# CVE in that CVE's VendorIDs. The summary lists the first apart from the
# counts and shows the second next to the CVE id.
cat > "$OUT/adv_1.0_security.json" <<'JSON'
{"Results":[{"Target":"Node.js","Vulnerabilities":[
 {"VulnerabilityID":"CVE-2020-8203","VendorIDs":["NSWG-ECO-516","CVE-2020-8203","NSWG-ECO-516"],"PkgName":"lodash","InstalledVersion":"4.17.15","Severity":"HIGH"}]}],
 "Advisories":[
 {"VulnerabilityID":"DLA-4792-1","PkgName":"tzdata","PkgIdentifier":{"PURL":"pkg:deb/debian/tzdata@2025b-0%2Bdeb12u2?arch=all"},"InstalledVersion":"2025b-0+deb12u2","FixedVersion":"2026c-0+deb12u1","Title":"tzdata - new timezone database","Severity":"UNKNOWN","Target":"sample (debian 12.12)"},
 {"VulnerabilityID":"ELSA-2024-12698","PkgName":"ovirt-engine","InstalledVersion":"4.5.5-1.20.el8","Description":"no title","Severity":"weird","Target":"sample (oracle 8.10)"},
 {"VulnerabilityID":""}, "junk"]}
JSON
cat > "$OUT/advnone_1.0_security.json" <<'JSON'
{"Results":[{"Target":"x","Vulnerabilities":[{"VulnerabilityID":"CVE-2021-1","PkgName":"a","Severity":"LOW"}]}]}
JSON
cat > "$OUT/advbad_1.0_security.json" <<'JSON'
{"Results":[],"Advisories":{"oops":1}}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os, json
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
# A long list is capped at MAX_ADVISORY_ROWS but the count is kept.
n = server.MAX_ADVISORY_ROWS + 3
big = {"Results": [], "Advisories": [
    {"VulnerabilityID": "DLA-%d-1" % i, "PkgName": "p", "Severity": "LOW"} for i in range(n)]}
with open(os.path.join(os.environ["SBOM_OUTPUT_DIR"], "advbig_1.0_security.json"), "w") as f:
    json.dump(big, f)
s = server.security_summary("adv_1.0")
assert s["TOTAL"] == 1 and s["HIGH"] == 1 and s["UNKNOWN"] == 0, s
assert s["advisoryCount"] == 2, s
assert s["advisories"] == [
    {"id": "DLA-4792-1", "pkg": "tzdata", "installed": "2025b-0+deb12u2", "severity": "UNKNOWN",
     "title": "tzdata - new timezone database", "target": "sample (debian 12.12)",
     "fixed": "2026c-0+deb12u1", "purl": "pkg:deb/debian/tzdata@2025b-0%2bdeb12u2"},
    {"id": "ELSA-2024-12698", "pkg": "ovirt-engine", "installed": "4.5.5-1.20.el8", "severity": "UNKNOWN",
     "title": "no title", "target": "sample (oracle 8.10)"},
], s["advisories"]
assert s["vulnerabilities"][0]["aliases"] == ["NSWG-ECO-516"], s["vulnerabilities"][0]
for rid in ("advnone_1.0", "advbad_1.0"):
    o = server.security_summary(rid)
    assert "advisoryCount" not in o and "advisories" not in o, (rid, o)
none = server.security_summary("advnone_1.0")
assert "aliases" not in none["vulnerabilities"][0], none
b = server.security_summary("advbig_1.0")
assert b["advisoryCount"] == n and len(b["advisories"]) == server.MAX_ADVISORY_ROWS, b["advisoryCount"]
assert b["TOTAL"] == 0, b
PY
then
    pass "advisoryCount/advisories listed apart from the counts and capped; CVE aliases from VendorIDs"
else
    fail "advisories exposure is wrong"
fi
rm -f "$OUT"/adv*_1.0_*

echo "== component-versions template CSV is a listed artifact =="
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
assert "fw_1.0_component-versions.template.csv".endswith(server.ARTIFACT_SUFFIXES)
PY
then
    pass "_component-versions.template.csv is in ARTIFACT_SUFFIXES"
else
    fail "_component-versions.template.csv missing from ARTIFACT_SUFFIXES"
fi

echo "== components remaining list is a listed artifact, an incomplete leftover is not =="
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
assert "fw_1.0_components.remaining.cdx.json".endswith(server.ARTIFACT_SUFFIXES)
assert not "fw_1.0_bom.json.incomplete".endswith(server.ARTIFACT_SUFFIXES)
PY
then
    pass "_components.remaining.cdx.json is listed and _bom.json.incomplete is not"
else
    fail "_components.remaining.cdx.json or _bom.json.incomplete listed wrongly in ARTIFACT_SUFFIXES"
fi

echo "== purl attached to vulnerability rows (security_summary) =="
# Two different components (different ecosystems) can share a name and
# installed version by coincidence. Without the purl on each row, a consumer
# joining/grouping by pkg+installed alone (groupByUpgrade on the frontend)
# would merge findings that belong to two unrelated components.
cat > "$OUT/purl_1.0_security.json" <<'JSON'
{"Results":[{"Vulnerabilities":[
  {"VulnerabilityID":"CVE-1","Severity":"HIGH","PkgName":"foo","InstalledVersion":"1.0",
   "PkgIdentifier":{"PURL":"pkg:npm/foo@1.0"}},
  {"VulnerabilityID":"CVE-2","Severity":"LOW","PkgName":"foo","InstalledVersion":"1.0",
   "PkgIdentifier":{"PURL":"pkg:golang/foo@1.0"}},
  {"VulnerabilityID":"CVE-3","Severity":"LOW","PkgName":"libfoo","InstalledVersion":"1.0"}
]}]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
vulns = {x["id"]: x for x in server.security_summary("purl_1.0")["vulnerabilities"]}
assert vulns["CVE-1"]["purl"] == "pkg:npm/foo@1.0", vulns["CVE-1"]
assert vulns["CVE-2"]["purl"] == "pkg:golang/foo@1.0", vulns["CVE-2"]
assert vulns["CVE-1"]["purl"] != vulns["CVE-2"]["purl"], "different components must not share a purl"
assert "purl" not in vulns["CVE-3"], vulns["CVE-3"]  # no PkgIdentifier -> omitted, not guessed
PY
then
    pass "purl attached to each vulnerability row when Trivy resolved one"
else
    fail "purl attachment is wrong"
fi
rm -f "$OUT"/purl_1.0_*

echo "== untrusted SBOM shapes must not crash the summaries (ANALYZE mode) =="
# ANALYZE copies an uploaded SBOM verbatim; CycloneDX does not force components[]
# to be objects or properties/licenses/externalReferences to be arrays. A crafted
# SBOM must degrade (skip the malformed element) instead of crashing
# sbom_summary/list_scans and leaving the SSE 'done' event unsent (UI hangs) or
# permanently breaking the Recent-scans sidebar.
# (a) scalar entries mixed into components[].
cat > "$OUT/evil_scal_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX",
 "metadata":{"component":{"name":"evil-scal","version":"1.0","type":"application"}},
 "components":["x", 42, null,
   {"type":"library","name":"real","version":"1.0","purl":"pkg:pypi/real@1.0"}]}
JSON
# (b) dict components whose properties/licenses/externalReferences are scalars,
# and a metadata that is itself a scalar — every list/dict field must degrade.
cat > "$OUT/evil_field_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","metadata":"oops",
 "components":[
   {"name":"bad","properties":"x","licenses":"y","externalReferences":7,"type":"library"},
   {"name":"good","version":"2.0","type":"library","purl":"pkg:npm/good@2.0",
    "properties":[null,"scalar",{"name":"bomlens:eol","value":"true"}],
    "licenses":[{"license":{"id":"MIT"}}]}
 ]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

# (a) scalar components are skipped, and neither counted nor listed.
s = server.sbom_summary("evil_scal_1.0")
assert s is not None, "summary crashed on scalar components"
rows = {r["name"]: r for r in s["componentList"]}
assert list(rows) == ["real"], rows          # scalars dropped, real kept
assert rows["real"]["purl"] == "pkg:pypi/real@1.0", rows["real"]
assert s["components"] == 1, s                # what is counted is what is listed

# (b) scalar properties/licenses/externalReferences and a scalar metadata all
# degrade to empty: the malformed component still yields a row, the well-formed
# one is fully summarized (eol property + MIT license), and eolCount counts it.
s2 = server.sbom_summary("evil_field_1.0")
assert s2 is not None, "summary crashed on scalar object fields"
rows2 = {r["name"]: r for r in s2["componentList"]}
assert set(rows2) == {"bad", "good"}, rows2
assert rows2["bad"]["licenses"] == [] and "eol" not in rows2["bad"], rows2["bad"]
assert rows2["good"]["licenses"] == ["MIT"], rows2["good"]
assert rows2["good"]["eol"] == "true", rows2["good"]
assert s2["eolCount"] == 1, s2

# scan_detail re-opens the poisoned scan without crashing (the done-event shape).
assert server.scan_detail("evil_scal_1.0")["ok"] is True

# (c) list_scans walks EVERY scan in OUTPUT_DIR, so one poisoned folder must not
# break the whole Recent list: it returns for both malformed scans.
ids = {x["id"]: x for x in server.list_scans()}
assert "evil_scal_1.0" in ids and "evil_field_1.0" in ids, ids
assert ids["evil_scal_1.0"]["components"] == 1, ids["evil_scal_1.0"]
assert ids["evil_field_1.0"]["project"] == "evil_field_1.0", ids["evil_field_1.0"]
PY
then
    pass "malformed components / scalar object fields degrade (no crash; valid components summarized)"
else
    fail "untrusted SBOM shapes crashed a summary (see assertion above)"
fi
rm -f "$OUT"/evil_scal_1.0_* "$OUT"/evil_field_1.0_*

rm -f "$OUT"/demo_1.0_* "$OUT"/flat_1.0_* "$OUT"/bad_1.0_*

echo "== the root component is not a dependency of itself =="
# An AI scan folds the root model INTO components[], unlike a software scan whose
# root lives only in metadata. The root also keys the dependency graph, so it was
# picked up as a transitive dependency of its own SBOM: three referenced datasets
# were reported as "3 direct · 1 transitive" and the model carried a scope badge.
cat > "$OUT/mlroot_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
 "metadata":{"component":{"bom-ref":"root-model","type":"machine-learning-model",
   "name":"root-model","version":"1.0"}},
 "components":[
   {"bom-ref":"root-model","type":"machine-learning-model","name":"root-model","version":"1.0"},
   {"bom-ref":"ds-a","type":"data","name":"ds-a","version":"1"},
   {"bom-ref":"ds-b","type":"data","name":"ds-b","version":"1"}],
 "dependencies":[{"ref":"root-model","dependsOn":["ds-a","ds-b"]},
   {"ref":"ds-a","dependsOn":[]},{"ref":"ds-b","dependsOn":[]}]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
s = server.sbom_summary("mlroot_1.0")
assert s["directCount"] == 2, ("both datasets are direct", s)
assert s["transitiveCount"] == 0, ("the root is not a transitive dep of itself", s)
rows = {r["name"]: r for r in s["componentList"]}
assert rows["ds-a"]["scope"] == "direct", rows["ds-a"]
assert "scope" not in rows["root-model"] or not rows["root-model"]["scope"], (
    "the root component carries no scope", rows["root-model"])
PY
then
    pass "the root model is excluded from the dependency scope index"
else
    fail "the root model is excluded from the dependency scope index"
fi
rm -f "$OUT"/mlroot_1.0_*

echo "== conformance checks exposure (G7 split) =="
# Generate a real conformance report for the AI fixture, then check that
# conformance_summary surfaces the per-check array with the G7 (g7-*) checks.
if command -v jq >/dev/null 2>&1; then
    PROJECT=conf GEN_AT=2026-01-01 bash "$ROOT_DIR/docker/lib/validate-sbom.sh" \
        "$ROOT_DIR/tests/fixtures/aibom-owasp-1_7.json" "$OUT/conf_1.0" >/dev/null 2>&1
    if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
c = server.conformance_summary("conf_1.0")
assert c is not None, "no conformance summary"
checks = c.get("checks") or []
assert len(checks) > 0, "checks not exposed"
g7 = [x for x in checks if x["id"].startswith("g7-")]
base = [x for x in checks if not x["id"].startswith("g7-")]
# Registry-driven: the full G7 checklist (7 clusters), not just the 6 model checks.
assert len(g7) >= 40, ("expected the full G7 checklist", len(g7))
assert len(base) >= 1, "no base checks"
assert all(x["required"] is False for x in g7), "G7 checks must be advisory"
# The cluster + source fields must survive server normalization (else the UI can't
# group by cluster or badge the data source).
assert all(set(x) >= {"id", "label", "required", "status", "detail", "evidence",
                      "cluster", "source"} for x in checks)
assert len({x["cluster"] for x in g7}) >= 7, "G7 checks should span the 7 clusters"
assert {x["source"] for x in g7} >= {"auto", "na"}, "G7 source tags not passed through"
# Passing G7 elements carry their satisfying SBOM values as evidence.
lic = next(x for x in g7 if x["id"] == "g7-model-license")
assert lic["status"] == "pass" and any("Apache-2.0" in e for e in lic["evidence"]), (
    "g7-model-license evidence missing", lic)
assert lic["cluster"] == "models", ("g7-model-license cluster", lic)
# Regulatory crosswalk: validate-sbom.sh joins regulation-crosswalk.json onto the
# G7 checks. conformance_summary must pass through the per-check `regulations`
# array and the top-level `regulatoryCrosswalk` rollup (dropping either hides the
# documentation-preparation view from the UI).
xw = c.get("regulatoryCrosswalk")
assert isinstance(xw, dict), ("no regulatoryCrosswalk", type(xw))
assert xw.get("disclaimer"), "crosswalk disclaimer missing"
fws = xw.get("frameworks") or []
assert len(fws) >= 1, "no crosswalk frameworks"
assert {"id", "title", "source", "total", "present", "gap", "review", "failed",
        "elements"} <= set(fws[0]), fws[0]
# The four counts have to account for every mapped requirement. They did not:
# `failed` was absent and the only consumer worked it out as a remainder, then
# labelled that remainder "advisory" — so a failure was displayed as the mildest
# category there is.
for fw in fws:
    assert fw["present"] + fw["gap"] + fw["failed"] + fw["review"] == fw["total"], fw
el = fws[0]["elements"][0]
assert {"label", "status", "source", "refs"} <= set(el), el
# The per-check mapping is preserved as {framework, ref, basis}.
mapped = [x for x in g7 if x.get("regulations")]
assert len(mapped) >= 1, "no per-check regulations passed through"
reg = mapped[0]["regulations"][0]
assert {"framework", "ref", "basis"} <= set(reg), reg
# Base (non-G7) format checks carry crosswalk mappings too: the CRA/NTIA SBOM
# baselines apply to every SBOM, not just AI ones, so the plain CycloneDX checks
# pick up their references the same way a G7 element does. At least one base check
# is mapped (spec-version, name-version, …), and any that are use the same shape.
base_mapped = [x for x in base if x.get("regulations")]
assert len(base_mapped) >= 1, "base format checks should carry crosswalk mappings"
assert {"framework", "ref", "basis"} <= set(base_mapped[0]["regulations"][0]), base_mapped[0]
# The Korean label a registry declares for its element rides alongside the English
# one. The contract itself stays English (asserted elsewhere); this is what lets a
# client render the row in Korean without translating the contract.
assert all("labelKo" in x for x in checks), "labelKo not exposed"
assert any(x["labelKo"] for x in g7), "no G7 element carries its Korean label"
# The checks this pipeline writes itself carry a threshold or a spec version in
# their label, so they cannot be looked up whole. They are matched by pattern
# against the same catalog the reports use, and every check now arrives with a
# Korean label and detail. Without them a Korean reader got seventeen English
# requirement names, each followed by an English measurement, under a Korean
# heading.
assert all("detailKo" in x for x in checks), "detailKo not exposed"
assert all(x["labelKo"] for x in base), (
    "every format check carries a Korean label",
    [x["id"] for x in base if not x["labelKo"]])
assert any(x["detailKo"] for x in base), "no format check carries a Korean detail"
# Why an element could not be judged. validate-sbom.sh marks the checks with
# nothing in this document to measure (package coverage over an ML-BOM that has
# no packages) as naKind "not-applicable", and both CLI reports render them as
# N/A. Dropping the field here made the UI draw them as ordinary warnings, count
# them into the mandatory denominator (6/8 instead of 6/6) and fold them into the
# "needs a person" tally (21 instead of 14).
assert all("naKind" in x for x in checks), "naKind not exposed"
na = [x for x in checks if x["naKind"] == "not-applicable"]
assert len(na) >= 1, "an ML-BOM with no packages must mark package checks N/A"
assert all(x["source"] == "na" for x in na), ("N/A rows carry source na", na[0])
cisa = [x for x in checks if x["id"].startswith("cisa-")]
assert len(cisa) >= 20, ("the 2026 minimum elements should be measured too", len(cisa))
assert any(x["labelKo"] for x in cisa), "no CISA element carries its Korean label"
# What a person has to establish, for the elements no scan can settle and for the
# one checkable in a form this report cannot see (a detached signature). The .md
# and .html reports have carried these all along; the UI could not see them.
guided = [x for x in checks if x.get("reviewGuide")]
assert len(guided) >= 1, "reviewGuide not exposed"
assert {"how", "howKo", "docUrl"} <= set(guided[0]["reviewGuide"]), guided[0]
assert any(x["id"] == "cisa-sbom-author-signature" for x in guided), (
    "the detached-signature note is the one a reader most needs")
PY
    then
        pass "conformance_summary exposes the full G7 checklist with cluster/source/crosswalk"
    else
        fail "conformance checks exposure / G7 split / crosswalk is wrong"
    fi
    rm -f "$OUT"/conf_1.0_*
else
    echo "  SKIP: jq not available for conformance generation"
fi

echo "== sbom_summary reports the firmware scope from the SBOM's own properties =="
# scan-firmware.sh stamps bomlens:firmware:* on the root component and lists
# unblob among the tools. The summary exposes them as firmwareScope only for a
# document that scan produced: a merged SBOM keeps the root component of an
# earlier firmware scan, and a submitted one is a supplier's data, and neither may
# present those numbers as its own. Values are accepted only if plainly numbers or
# names, and it is null when nothing went unopened.
FWPROPS='[
  {"name":"bomlens:firmware:input-bytes","value":"1000000"},
  {"name":"bomlens:firmware:unknown-bytes","value":"250000"},
  {"name":"bomlens:firmware:unknown-top-level-percent","value":"25"},
  {"name":"bomlens:firmware:extraction-failed","value":"2"},
  {"name":"bomlens:firmware:encrypted-regions","value":"1"},
  {"name":"bomlens:firmware:extraction-failed-formats","value":"ubi,squashfs_v4_le"},
  {"name":"bomlens:firmware:missing-extractors","value":"sasquatch<img src=x>"}]'
mkfw() { # name, tools-json, properties-json
    jq -n --argjson t "$2" --argjson p "$3" \
        '{bomFormat:"CycloneDX",specVersion:"1.6",metadata:{tools:{components:$t},component:{type:"firmware",name:"fw.bin",properties:$p}},components:[{name:"a",version:"1",type:"library"}]}' \
        > "$OUT/$1_1.0_bom.json"
}
mkfw fwscope '[{"type":"application","name":"unblob"}]' "$FWPROPS"
mkfw fwmerged '[{"type":"application","name":"bomlens-merge"}]' "$FWPROPS"
mkfw fwfull '[{"type":"application","name":"unblob"}]' '[
  {"name":"bomlens:firmware:input-bytes","value":"1000"},
  {"name":"bomlens:firmware:unknown-bytes","value":"0"},
  {"name":"bomlens:firmware:extraction-failed","value":"0"},
  {"name":"bomlens:firmware:encrypted-regions","value":"0"}]'
mkfw fwbad '[{"type":"application","name":"unblob"}]' '[
  {"name":"bomlens:firmware:input-bytes","value":"1000"},
  {"name":"bomlens:firmware:unknown-bytes","value":"-250000"},
  {"name":"bomlens:firmware:unknown-top-level-percent","value":"1e999"},
  {"name":"bomlens:firmware:extraction-failed","value":"0"},
  {"name":"bomlens:firmware:encrypted-regions","value":"0"}]'
mkfw fwmany '[{"type":"application","name":"unblob"}]' '[
  {"name":"bomlens:firmware:input-bytes","value":"1000"},
  {"name":"bomlens:firmware:extraction-failed-formats","value":"a,b,c,d,e,f,g,h,i,j,k,l"},
  {"name":"bomlens:firmware:missing-extractors","value":"x"}]'
cat > "$OUT/fwnone_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"a","version":"1","type":"library"}]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
def scope(i): return server.sbom_summary(i + "_1.0")["firmwareScope"]
f = scope("fwscope")
assert f["unknownPercent"] == 25.0 and f["unknownBytes"] == 250000, f
assert f["failedSteps"] == 2 and f["encryptedRegions"] == 1, f
assert f["failedFormats"] == ["ubi", "squashfs_v4_le"], f
assert f["missingExtractors"] == ["sasquatchimgsrcx"], ("markup not reduced", f["missingExtractors"])
assert scope("fwmerged") is None, "a merged SBOM must not present an earlier scan's coverage as its own"
assert scope("fwfull") is None, "an image opened in full must give no scope"
assert scope("fwnone") is None, "a document with no properties must give no scope"
b = scope("fwbad")
assert b is None, ("a malformed number must be dropped, not repaired into a plausible one", b)
m = scope("fwmany")
assert len(m["failedFormats"]) == 10 and m["namesMore"] == 2, m
PY
then
    pass "sbom_summary gives firmwareScope only for a scan that unpacked the image, and only from plain values"
else
    fail "sbom_summary firmwareScope contract"
fi
rm -f "$OUT"/fwscope_1.0_bom.json "$OUT"/fwmerged_1.0_bom.json "$OUT"/fwfull_1.0_bom.json \
      "$OUT"/fwbad_1.0_bom.json "$OUT"/fwmany_1.0_bom.json "$OUT"/fwnone_1.0_bom.json

echo "== conformance_summary passes through pipelineStepsFailed =="
# validate-sbom.sh already dedupes/orders/caps this off the SBOM's own
# bomlens:pipeline-step-failed properties; conformance_summary must pass it
# through, and default to []/0 for a report generated before this field
# existed (an old _conformance.json on disk, or one hand-crafted without it),
# rather than surfacing a missing key as null and breaking the frontend type.
if command -v jq >/dev/null 2>&1; then
    jq '.metadata.properties = [
      {"name":"bomlens:pipeline-step-failed","value":"normalize"},
      {"name":"bomlens:pipeline-step-failed","value":"enrich-cpe"},
      {"name":"bomlens:pipeline-step-failed","value":"normalize"}
    ]' "$ROOT_DIR/tests/fixtures/good-cyclonedx.json" > "$OUT/psfweb_1.0_bom.json"
    PROJECT=psfweb GEN_AT=2026-01-01 bash "$ROOT_DIR/docker/lib/validate-sbom.sh" \
        "$OUT/psfweb_1.0_bom.json" "$OUT/psfweb_1.0" >/dev/null 2>&1
    if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
c = server.conformance_summary("psfweb_1.0")
assert c is not None, "no conformance summary"
assert c.get("pipelineStepsFailed") == ["normalize", "enrich-cpe"], (
    "pipelineStepsFailed not passed through / not deduped", c.get("pipelineStepsFailed"))
assert c.get("pipelineStepsFailedMore") == 0, c.get("pipelineStepsFailedMore")
PY
    then
        pass "conformance_summary passes through pipelineStepsFailed, deduped"
    else
        fail "conformance_summary did not pass through pipelineStepsFailed"
    fi
    rm -f "$OUT"/psfweb_1.0_*

    # An old report predates the field entirely -- absence, not null or a crash.
    PROJECT=psfold GEN_AT=2026-01-01 bash "$ROOT_DIR/docker/lib/validate-sbom.sh" \
        "$ROOT_DIR/tests/fixtures/good-cyclonedx.json" "$OUT/psfold_1.0" >/dev/null 2>&1
    jq 'del(.pipelineStepsFailed, .pipelineStepsFailedMore)' \
        "$OUT/psfold_1.0_conformance.json" > "$OUT/psfold_1.0_conformance.json.tmp" \
        && mv "$OUT/psfold_1.0_conformance.json.tmp" "$OUT/psfold_1.0_conformance.json"
    if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
c = server.conformance_summary("psfold_1.0")
assert c is not None, "no conformance summary"
assert c.get("pipelineStepsFailed") == [], ("an old report must default to []", c.get("pipelineStepsFailed"))
assert c.get("pipelineStepsFailedMore") == 0, ("an old report must default to 0", c.get("pipelineStepsFailedMore"))
PY
    then
        pass "an old report with no pipelineStepsFailed key defaults to [] and 0"
    else
        fail "an old report without pipelineStepsFailed was not defaulted safely"
    fi
    rm -f "$OUT"/psfold_1.0_*
else
    echo "  SKIP: jq not available for conformance generation"
fi

echo "== conformance_summary passes through the result-quality signals =="
# emptyResult / softwareComponentCount / licenseCoverage (validate-sbom.sh) drive
# the panel's empty-result and zero-license warnings. They must pass through as
# typed values, drop malformed ones, and stay absent for an older report.
if command -v jq >/dev/null 2>&1; then
    PROJECT=rqweb GEN_AT=2026-01-01 bash "$ROOT_DIR/docker/lib/validate-sbom.sh" \
        "$ROOT_DIR/tests/fixtures/good-cyclonedx.json" "$OUT/rqweb_1.0" >/dev/null 2>&1
    if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" "$OUT/rqweb_1.0_conformance.json" <<'PY'
import sys, os, json
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
path = sys.argv[2]
orig = json.load(open(path))
c = server.conformance_summary("rqweb_1.0")
assert c["emptyResult"] is False and c["softwareComponentCount"] > 0, c
lc = c["licenseCoverage"]
assert set(lc) == {"declared", "total", "pct"} and lc["total"] == c["softwareComponentCount"], lc

def rewrite(mutate):
    d = json.loads(json.dumps(orig)); mutate(d)
    json.dump(d, open(path, "w"))
    return server.conformance_summary("rqweb_1.0")

def empty(d):
    d["softwareComponentCount"] = 0; d["emptyResult"] = True
    d["licenseCoverage"] = {"declared": 0, "total": 0, "pct": None}
c = rewrite(empty)
assert c["emptyResult"] is True and c["licenseCoverage"]["pct"] is None, c

def bad(d):
    d["emptyResult"] = "yes"; d["softwareComponentCount"] = -3
    d["licenseCoverage"] = {"declared": "x", "total": 5, "pct": 7}
c = rewrite(bad)
for k in ("emptyResult", "softwareComponentCount", "licenseCoverage"):
    assert k not in c, ("malformed value leaked", k, c.get(k))

def pctbad(d):
    d["licenseCoverage"] = {"declared": 1, "total": 2, "pct": 900}
assert rewrite(pctbad)["licenseCoverage"] == {"declared": 1, "total": 2, "pct": None}
def pctfloat(d):
    d["licenseCoverage"] = {"declared": 1, "total": 2, "pct": 33.3}
assert rewrite(pctfloat)["licenseCoverage"]["pct"] is None
def pctbool(d):
    d["licenseCoverage"] = {"declared": 1, "total": 2, "pct": True}
assert rewrite(pctbool)["licenseCoverage"]["pct"] is None
def over(d):
    d["licenseCoverage"] = {"declared": 9, "total": 2, "pct": 50}
assert "licenseCoverage" not in rewrite(over)
def contradict(d):
    d["emptyResult"] = True; d["softwareComponentCount"] = 157
c = rewrite(contradict)
assert "emptyResult" not in c or "softwareComponentCount" not in c, c
# A result that is not empty can count no package: a merge of input roots
# only, which the count leaves out. Both fields are kept.
def roots_only(d):
    d["emptyResult"] = False; d["softwareComponentCount"] = 0
c = rewrite(roots_only)
assert c["emptyResult"] is False and c["softwareComponentCount"] == 0, c

def old(d):
    for k in ("emptyResult", "softwareComponentCount", "licenseCoverage"):
        d.pop(k, None)
c = rewrite(old)
for k in ("emptyResult", "softwareComponentCount", "licenseCoverage"):
    assert k not in c, ("an old report must not gain", k)
PY
    then
        pass "conformance_summary passes through, validates and defaults the result-quality signals"
    else
        fail "conformance_summary result-quality signals wrong"
    fi
    rm -f "$OUT"/rqweb_1.0_*
else
    echo "  SKIP: jq not available for conformance generation"
fi

echo "== conformance_summary passes through the supplier's version explanations =="
# The versions-needed row of the skt-submission profile lists the components the
# supplier explained instead of versioning. The row can pass with a non-empty
# list, and the reviewer still needs to see it, so the list rides on the row.
# Only the three known reasons survive, non-dict entries drop, the list is capped,
# and the key is absent when nothing is explained.
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" "$OUT/explweb_1.0_conformance.json" <<'PY'
import sys, os, json
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
path = sys.argv[2]
explained = [
    {"name": "libradius", "reason": "own-code"},
    {"name": "vendor-blob", "reason": "not-open-source"},
    {"name": "quagga", "reason": "version-unknown"},
    {"name": "bogus", "reason": "made-up"},
    "not-a-dict",
    {"name": "noreason"},
]
json.dump({"result": "pass", "checks": [
    {"id": "versions-needed", "required": True, "status": "pass",
     "detail": "0 without a version, 3 explained by the supplier",
     "detail_ko": "버전 없음 0개, 공급사 소명 3개", "missing": [],
     "explained": explained},
    {"id": "name-version", "required": True, "status": "pass", "detail": "", "missing": []},
]}, open(path, "w"))
c = server.conformance_summary("explweb_1.0")
rows = {x["id"]: x for x in c["checks"]}
assert rows["versions-needed"]["explained"] == [
    {"name": "libradius", "reason": "own-code"},
    {"name": "vendor-blob", "reason": "not-open-source"},
    {"name": "quagga", "reason": "version-unknown"},
], rows["versions-needed"].get("explained")
assert "explained" not in rows["name-version"], "an empty list must be omitted"
many = [{"name": f"c{i}", "reason": "own-code"} for i in range(server.MAX_CONFORMANCE_MISSING + 10)]
json.dump({"result": "pass", "checks": [
    {"id": "versions-needed", "status": "pass", "explained": many},
    {"id": "other", "status": "pass", "explained": "not-a-list"},
]}, open(path, "w"))
c = server.conformance_summary("explweb_1.0")
rows = {x["id"]: x for x in c["checks"]}
assert len(rows["versions-needed"]["explained"]) == server.MAX_CONFORMANCE_MISSING
assert "explained" not in rows["other"], "a non-list value must be dropped"
assert "submissionJudgedAs" not in c, "absent when nothing was relaxed"
for value, kept in (("FIRMWARE", True), ("ROOTFS", True), ("YOCTO", True), ("SOURCE", False), ("<b>", False)):
    json.dump({"result": "pass", "checks": [], "submissionJudgedAs": value}, open(path, "w"))
    c = server.conformance_summary("explweb_1.0")
    assert (c.get("submissionJudgedAs") == value) == kept, (value, c.get("submissionJudgedAs"))
PY
then
    pass "conformance_summary passes through explained, filtered and capped"
else
    fail "conformance_summary explained pass-through wrong"
fi
rm -f "$OUT"/explweb_1.0_*

echo "== ai profile summary (ai_profile_summary) =="
# generate-ai-profile.sh re-aggregates the conformance + SBOM artifacts into a
# governance card. ai_profile_summary must return the light rollup for an AI SBOM
# and None when no profile exists (non-AI scan).
if command -v jq >/dev/null 2>&1; then
    PROJECT=aip GEN_AT=2026-01-01 bash "$ROOT_DIR/docker/lib/validate-sbom.sh" \
        "$ROOT_DIR/tests/fixtures/aibom-owasp-1_7.json" "$OUT/aip_1.0" >/dev/null 2>&1
    # A matching _bom.json carrying one behavioral-use license flag (test-aibom.sh
    # pattern) so licenseReview is non-empty, plus the bomlens:assessment:* verdict
    # assess-ai-risk.sh would stamp so riskAssessment is populated.
    jq '.components[0].properties = ((.components[0].properties // []) + [
          {name:"bomlens:licenseReview",value:"behavioral-use"},
          {name:"bomlens:assessment:overall",value:"conditional"},
          {name:"bomlens:assessment:axes",value:"license"},
          {name:"bomlens:assessment:license",value:"conditional"},
          {name:"bomlens:assessment:license:keys",value:"llama-community"},
          {name:"bomlens:assessment:reasons",value:"Llama community license"}])
        | .components += [{type:"library",name:"vendor-sdk",version:"1.0",
            properties:[{name:"bomlens:licenseReview",value:"proprietary"}]}]' \
        "$ROOT_DIR/tests/fixtures/aibom-owasp-1_7.json" > "$OUT/aip_1.0_bom.json"
    bash "$ROOT_DIR/docker/lib/generate-ai-profile.sh" "$OUT/aip_1.0" "aip" >/dev/null 2>&1
    if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
p = server.ai_profile_summary("aip_1.0")
assert p is not None, "no ai profile summary"
assert p["conformanceResult"] in ("pass", "warn", "fail", "unknown"), p["conformanceResult"]
g7 = p["g7"]
assert {"total", "auto", "present", "gap", "review", "clusters"} <= set(g7), g7
assert g7["total"] >= 40, ("expected full G7 checklist", g7["total"])
assert len(g7["clusters"]) >= 7, "clusters not summarized"
assert {"cluster", "total", "present", "gap", "review"} <= set(g7["clusters"][0]), g7["clusters"][0]
# Light payload: the big arrays are dropped from the card summary.
assert "reviewItems" not in g7, "reviewItems must be dropped from the card summary"
lic = p["licenseReview"]
assert lic["total"] >= 2 and lic["behavioral"] >= 1, lic
assert lic["proprietary"] == 1, ("proprietary count not passed through", lic)
assert lic["noDerivatives"] == 0, lic
assert "items" not in lic, "licenseReview.items must be dropped from the card summary"
xw = p["regulatoryCrosswalk"]
assert xw["disclaimer"], "crosswalk disclaimer missing"
assert len(xw["frameworks"]) >= 1, "no crosswalk frameworks in profile"
assert {"id", "title", "total", "present", "gap", "review"} <= set(xw["frameworks"][0]), xw["frameworks"][0]
assert "elements" not in xw["frameworks"][0], "crosswalk elements must be dropped from the card summary"
# Model risk assessment (assess-ai-risk.sh verdicts re-aggregated by
# generate-ai-profile.sh): counts + per-model verdicts with the registry's
# joined summary/conditions and the always-riding disclaimer must pass through.
ra = p.get("riskAssessment")
assert isinstance(ra, dict), "riskAssessment dropped from the profile card"
assert ra["counts"] == {"ok": 0, "conditional": 1, "caution": 0, "review": 0}, ra["counts"]
assert ra["disclaimer"], "risk assessment disclaimer missing"
assert len(ra["models"]) == 1, ra["models"]
m0 = ra["models"][0]
assert m0["overall"] == "conditional", m0
assert m0["axes"].get("license") == "conditional" and "security" not in m0["axes"], m0["axes"]
assert m0["reasons"] == ["Llama community license"], m0["reasons"]
assert m0["summary"], "registry summary not joined onto the model verdict"
assert all({"id", "label", "label_ko"} <= set(c) for c in m0["conditions"]), m0["conditions"]
# Non-AI scan (no profile artifact) -> None.
assert server.ai_profile_summary("nope_9.9") is None, "expected None without a profile"
PY
    then
        pass "ai_profile_summary returns the light G7/license/crosswalk rollup, None without a profile"
    else
        fail "ai_profile_summary is wrong"
    fi
    rm -f "$OUT"/aip_1.0_*
else
    echo "  SKIP: jq not available for ai-profile generation"
fi

echo "== license review property (normalize -> sbom_summary) =="
# Normalize the AI-license fixture (adds bomlens:licenseReview), then check
# sbom_summary surfaces the behavioral-use / non-commercial / no-derivatives /
# proprietary class per component.
if command -v jq >/dev/null 2>&1; then
    jq '.components += [{type:"library",name:"vendor-sdk",version:"1.0",
          licenses:[{license:{name:"Proprietary"}}]}]' \
        "$ROOT_DIR/tests/fixtures/notice-ai-licenses.json" > "$OUT/lic_1.0_bom.json"
    bash "$ROOT_DIR/docker/lib/normalize-sbom.sh" "$OUT/lic_1.0_bom.json" >/dev/null 2>&1
    if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
rows = {r["name"]: r for r in server.sbom_summary("lic_1.0")["componentList"]}
assert rows["some-llama-model"]["licenseReview"] == "behavioral-use", rows["some-llama-model"]
assert rows["some-nc-dataset"]["licenseReview"] == "non-commercial", rows["some-nc-dataset"]
assert rows["some-nd-dataset"]["licenseReview"] == "no-derivatives", rows["some-nd-dataset"]
assert rows["vendor-sdk"]["licenseReview"] == "proprietary", rows["vendor-sdk"]
assert "licenseReview" not in rows["ordinary-lib"], rows["ordinary-lib"]
PY
    then
        pass "licenseReview surfaced (behavioral-use / non-commercial / no-derivatives / proprietary; MIT unflagged)"
    else
        fail "licenseReview not surfaced correctly"
    fi
    rm -f "$OUT"/lic_1.0_*
fi

echo "== AI model risk verdict surfaced + counted (sbom_summary) =="
# assess-ai-risk.sh stamps bomlens:assessment:* (and enrich-aibom.sh the
# bomlens:hf:scan:* / bomlens:weights:*) on machine-learning-model and data
# components. sbom_summary must surface them per-row (assessment/assessmentAxes/
# assessmentReasons/hfScanStatus/weightFormats), only for those AI types, and
# aggregate assessCounts over the MODEL verdicts (datasets excluded). A scan
# with no assessed model must omit the assessCounts key entirely.
cat > "$OUT/aimr_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX",
 "components":[
   {"name":"llama-model","version":"3.1","type":"machine-learning-model","purl":"pkg:huggingface/meta/llama@3.1",
    "properties":[{"name":"bomlens:assessment:overall","value":"caution"},
                  {"name":"bomlens:assessment:axes","value":"license,security,datasets"},
                  {"name":"bomlens:assessment:reasons","value":"Llama community license; pickle weights present"},
                  {"name":"bomlens:hf:scan:status","value":"suspicious"},
                  {"name":"bomlens:weights:formats","value":"bin,safetensors"}]},
   {"name":"clean-model","version":"1.0","type":"machine-learning-model",
    "properties":[{"name":"bomlens:assessment:overall","value":"ok"},
                  {"name":"bomlens:assessment:axes","value":"license,security"}]},
   {"name":"nc-dataset","version":"1.0","type":"data",
    "properties":[{"name":"bomlens:assessment:overall","value":"review"},
                  {"name":"bomlens:assessment:axes","value":"license,signals"}]},
   {"name":"plain-lib","version":"2.0","type":"library",
    "properties":[{"name":"bomlens:assessment:overall","value":"review"}]},
   {"name":"bare-model","version":"0.1","type":"machine-learning-model"}
 ]}
JSON
cat > "$OUT/aimrnone_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX",
 "components":[
   {"name":"flask","version":"2.0","type":"library","purl":"pkg:pypi/flask@2.0"},
   {"name":"bare-model","version":"0.1","type":"machine-learning-model"}
 ]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
s = server.sbom_summary("aimr_1.0")
rows = {r["name"]: r for r in s["componentList"]}
m = rows["llama-model"]
assert m["assessment"] == "caution", m
assert m["assessmentAxes"] == "license,security,datasets", m
assert m["assessmentReasons"] == "Llama community license; pickle weights present", m
assert m["hfScanStatus"] == "suspicious", m
assert m["weightFormats"] == "bin,safetensors", m
assert rows["clean-model"]["assessment"] == "ok", rows["clean-model"]
assert "hfScanStatus" not in rows["clean-model"], rows["clean-model"]   # no property -> absent
assert rows["nc-dataset"]["assessment"] == "review", rows["nc-dataset"]
assert "assessment" not in rows["plain-lib"], rows["plain-lib"]  # type-gated: never on a library
assert "assessment" not in rows["bare-model"], rows["bare-model"]  # unassessed -> absent
# KPI: models only (the caution llama + the ok clean-model); the review dataset
# and the review-stamped library must NOT count.
assert s["assessCounts"] == {"ok": 1, "conditional": 0, "caution": 1, "review": 0}, s
# No assessed model (bare model / plain libraries) -> the key is omitted entirely.
assert "assessCounts" not in server.sbom_summary("aimrnone_1.0"), \
    server.sbom_summary("aimrnone_1.0")
PY
then
    pass "assessment surfaced per-row (AI types only) + assessCounts over model verdicts"
else
    fail "AI model risk verdict summary is wrong (see assertion above)"
fi
rm -f "$OUT"/aimr_1.0_* "$OUT"/aimrnone_1.0_*

echo "== models nested inside other components are listed and counted (sbom_summary) =="
cat > "$OUT/aimn_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX",
 "components":[
   {"name":"top-model","version":"1","type":"machine-learning-model",
    "properties":[{"name":"bomlens:assessment:overall","value":"ok"}]},
   {"name":"layer","version":"1","type":"library","components":[
     {"name":"nested-model","version":"1","type":"machine-learning-model",
      "properties":[{"name":"bomlens:assessment:overall","value":"caution"}]},
     {"name":"inner","version":"1","type":"library","components":[
       {"name":"deep-model","version":"1","type":"machine-learning-model",
        "properties":[{"name":"bomlens:assessment:overall","value":"review"}]}]},
     "junk", null]},
   {"name":"bad","version":"1","type":"library","components":"nope"}
 ]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
s = server.sbom_summary("aimn_1.0")
rows = {r["name"]: r for r in s["componentList"]}
assert rows["nested-model"]["assessment"] == "caution", rows
assert rows["deep-model"]["assessment"] == "review", rows
assert s["assessCounts"] == {"ok": 1, "conditional": 0, "caution": 1, "review": 1}, s
PY
then
    pass "nested models appear as rows and in assessCounts, at any depth"
else
    fail "nested model rows / assessCounts are wrong (see assertion above)"
fi
rm -f "$OUT"/aimn_1.0_*
echo "== components nested in other components are rows, counted once by bom-ref (sbom_summary, list_scans) =="
# A received SBOM may nest packages in the component they ship in, as CycloneDX
# allows (a firmware holding its packages). Each one is a row after the one it
# is nested in, at any depth; one written twice under a bom-ref is counted
# once; the nested files of a component stay under it (its delivered files).
mkdir -p "$OUT/nestplain_1.0"
cat > "$OUT/nestplain_1.0/nestplain_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX",
 "metadata":{"component":{"bom-ref":"root","name":"nestplain","version":"1.0","type":"application"}},
 "components":[
   {"bom-ref":"fw","name":"fw","version":"1","type":"firmware","components":[
     {"bom-ref":"busybox","name":"busybox","version":"1.36","type":"library",
      "licenses":[{"license":{"id":"GPL-2.0-only"}}],
      "components":[{"bom-ref":"zlib","name":"zlib","version":"1.3","type":"library"}]},
     {"bom-ref":"fw#bin","name":"bin/fw","type":"file"},
     {"bom-ref":"openssl","name":"openssl","version":"3","type":"library"}]},
   {"bom-ref":"openssl","name":"openssl","version":"3","type":"library"},
   {"bom-ref":"decl","name":"decl","version":"2","type":"application","components":[
     {"bom-ref":"decl#a","name":"a.bin","type":"file"}]}
 ]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
s = server.sbom_summary("nestplain_1.0")
names = [r["name"] for r in s["componentList"]]
assert names == ["fw", "busybox", "zlib", "openssl", "decl"], names
assert s["components"] == 5, s["components"]
rows = {r["name"]: r for r in s["componentList"]}
assert rows["busybox"]["licenses"] == ["GPL-2.0-only"], rows["busybox"]
assert rows["zlib"]["ref"] == "zlib", rows["zlib"]
scans = {r["id"]: r for r in server.list_scans()}
assert scans["nestplain_1.0"]["components"] == 5, scans["nestplain_1.0"]
# The parsed copy is read, the file is not changed.
import json
doc = json.load(open(os.path.join(os.environ["SBOM_OUTPUT_DIR"], "nestplain_1.0", "nestplain_1.0_bom.json")))
assert len(doc["components"]) == 3 and len(doc["components"][0]["components"]) == 3, doc
# A component holding only files comes back as it is.
one = [{"name": "d", "components": [{"name": "f", "type": "file"}]}]
assert server._source_packages(one)[0] is one[0]
# A package inside a file is listed; the file stays under its holder.
inf = [{"name": "h", "components": [{"name": "f", "type": "file", "components": [
    {"name": "lib", "type": "library", "bom-ref": "lib"}, {"name": "f2", "type": "file"}]}]}]
got = server._source_packages(inf)
assert [c["name"] for c in got] == ["h", "lib"], got
assert got[0]["components"] == [{"name": "f", "type": "file", "components": [{"name": "f2", "type": "file"}]}], got[0]
assert inf[0]["components"][0]["components"][0]["name"] == "lib"
# Nested data no collector marked stays under its holder; a collected dataset is listed.
dat = [{"name": "h", "components": [{"name": "cfg", "type": "data"},
       {"name": "ds", "type": "data", "properties": [{"name": "bomlens:dataset:collectedBy", "value": "hf"}]}]}]
assert [c["name"] for c in server._source_packages(dat)] == ["h", "ds"]
# AI usage items and build-tool marks are read at every depth, once by bom-ref.
ai = {"components": [{"name": "lib", "type": "library", "components": [
        {"name": "gpt", "type": "machine-learning-model", "bom-ref": "u1",
         "properties": [{"name": "bomlens:ai:usage", "value": "model"}]},
        {"name": "again", "bom-ref": "u1", "properties": [{"name": "bomlens:ai:usage", "value": "model"}]}]}]}
rows, _ = server._ai_usage_list(ai)
assert [r["name"] for r in rows] == ["gpt"], rows
svc = {"services": [{"name": "gw", "services": [
    {"name": "chat", "bom-ref": "s1", "properties": [{"name": "bomlens:ai:usage", "value": "ai-service"}]},
    {"name": "chat-again", "bom-ref": "s1", "properties": [{"name": "bomlens:ai:usage", "value": "ai-service"}]}]}]}
rows, _ = server._ai_usage_list(svc)
assert [r["name"] for r in rows] == ["chat"], rows
# Malicious and license-conflict totals count each bom-ref once at any depth,
# a file child included, as the risk report and the gate count them.
dup = {"bomFormat": "CycloneDX",
       "metadata": {"component": {"name": "app", "version": "1", "licenses": [{"license": {"id": "Apache-2.0"}}]}},
       "components": [
           {"bom-ref": "a", "name": "a", "version": "1", "type": "library",
            "properties": [{"name": "bomlens:malicious", "value": "true"},
                           {"name": "bomlens:licenseConflict", "value": "incompatible"}]},
           {"bom-ref": "h", "name": "h", "version": "1", "type": "library", "components": [
               {"bom-ref": "a", "name": "a", "version": "1", "type": "library",
                "properties": [{"name": "bomlens:malicious", "value": "true"},
                               {"name": "bomlens:licenseConflict", "value": "incompatible"}]},
               {"bom-ref": "h#f", "name": "f", "type": "file",
                "properties": [{"name": "bomlens:malicious", "value": "true"}]},
               {"bom-ref": "h#f", "name": "f", "type": "file",
                "properties": [{"name": "bomlens:malicious", "value": "true"}]}]}]}
json.dump(dup, open(os.path.join(os.environ["SBOM_OUTPUT_DIR"], "nestdup_1.0_bom.json"), "w"))
d = server.sbom_summary("nestdup_1.0")
assert d["maliciousCount"] == 2, d.get("maliciousCount")
assert d["conflictCounts"]["incompatible"] == 1, d["conflictCounts"]
os.remove(os.path.join(os.environ["SBOM_OUTPUT_DIR"], "nestdup_1.0_bom.json"))
# A scan-target mark this run did not write, nested in a plain component: the
# marked component is read as any holder, its file stays under it, its
# package is listed (the same in validate-sbom.sh and the web UI).
nt = {"components": [{"type": "application", "name": "h", "bom-ref": "h", "components": [
    {"type": "firmware", "name": "T", "bom-ref": "T", "properties": [{"name": "bomlens:scan-target", "value": "true"}],
     "components": [{"type": "file", "name": "tf", "bom-ref": "tf"}, {"type": "library", "name": "p", "bom-ref": "p"}]}]}]}
server._set_aside_untrusted_marks(nt, ("bomlens:scan-target",))
got = server._source_packages(nt["components"])
assert [(c["name"], [k["name"] for k in c.get("components", [])]) for c in got] == [("h", []), ("T", ["tf"]), ("p", [])], got
# What an unhonoured layer root holds is listed once by bom-ref, as what any
# holder holds: rows L, p and one malicious, not two.
ld = {"bomFormat": "CycloneDX", "metadata": {"component": {"name": "app", "version": "1"}},
      "components": [
          {"bom-ref": "L", "name": "L", "version": "1", "type": "library",
           "properties": [{"name": "bomlens:layerRoot", "value": "true"}], "components": [
               {"bom-ref": "p", "name": "p", "version": "1", "type": "library",
                "properties": [{"name": "bomlens:malicious", "value": "true"}]}]},
          {"bom-ref": "p", "name": "p", "version": "1", "type": "library",
           "properties": [{"name": "bomlens:malicious", "value": "true"}]}]}
server._set_aside_untrusted_marks(ld, ("bomlens:layerRoot",))
assert [c["name"] for c in server._source_packages(ld["components"])] == ["L", "p"], ld["components"]
# Lifted from marks this run did not write, in document order and once by
# bom-ref, as validate-sbom.sh lists them: the first copy of x (inside busybox,
# inside T1, inside L1) is the one kept; a scan target's own children inside
# an unhonoured layer root are not listed twice either.
m2 = {"components": [
    {"type": "application", "name": "L1", "bom-ref": "L1", "properties": [{"name": "bomlens:layerRoot", "value": "true"}], "components": [
        {"type": "file", "name": "L1f", "bom-ref": "L1f"},
        {"type": "firmware", "name": "T1", "bom-ref": "T1", "properties": [{"name": "bomlens:scan-target", "value": "true"}], "components": [
            {"type": "file", "name": "T1f", "bom-ref": "T1f"},
            {"type": "library", "name": "busybox", "bom-ref": "bb", "components": [
                {"type": "library", "name": "x", "bom-ref": "x", "version": "bb"},
                {"type": "file", "name": "bbf", "bom-ref": "bbf"}]}]}]},
    {"type": "application", "name": "L2", "bom-ref": "L2", "properties": [{"name": "bomlens:layerRoot", "value": "true"}], "components": [
        {"type": "library", "name": "x", "bom-ref": "x", "version": "L2"}]}]}
server._set_aside_untrusted_marks(m2, ("bomlens:layerRoot", "bomlens:scan-target"))
got = server._source_packages(m2["components"])
assert [(c["name"], c.get("version")) for c in got] == [("L1", None), ("T1", None), ("busybox", None), ("x", "bb"), ("L2", None)], got
mm = {"components": [
    {"type": "application", "name": "L", "bom-ref": "L", "properties": [{"name": "bomlens:layerRoot", "value": "true"}], "components": [
        {"type": "firmware", "name": "T", "bom-ref": "T", "properties": [{"name": "bomlens:scan-target", "value": "true"}], "components": [
            {"type": "file", "name": "tf", "bom-ref": "tf"}, {"type": "library", "name": "x", "bom-ref": "x"}]},
        {"type": "library", "name": "x", "bom-ref": "x"}]}]}
server._set_aside_untrusted_marks(mm, ("bomlens:layerRoot",))
got = server._source_packages(mm["components"])
assert [(c["name"], [k["name"] for k in c.get("components", [])]) for c in got] == [("L", []), ("T", []), ("tf", []), ("x", [])], got
# The scanned artifact of an image, binary or firmware scan is never a row: its
# files follow it, and what else it holds is listed once by bom-ref: a
# top-level copy wins, what the dropped copy holds is still listed, and the
# same the other way round.
tt = [{"type": "firmware", "name": "T", "bom-ref": "T", "properties": [{"name": "bomlens:scan-target", "value": "true"}],
       "components": [{"type": "file", "name": "tf", "bom-ref": "tf"},
                      {"type": "library", "name": "x", "bom-ref": "x", "version": "T",
                       "components": [{"type": "library", "name": "y", "bom-ref": "y"}]}]},
      {"type": "library", "name": "x", "bom-ref": "x", "version": "top"}]
got = server._source_packages(tt)
assert [(c["name"], c.get("version"), [k["name"] for k in c.get("components", [])]) for c in got] == [
    ("T", None, []), ("tf", None, []), ("y", None, []), ("x", "top", [])], got
got = server._source_packages(list(reversed(tt)))
assert [(c["name"], c.get("version")) for c in got] == [("x", "top"), ("T", None), ("tf", None), ("y", None)], got
# A merge's layer roots and scan targets have no row: their files take their
# place, and what they hold is listed once by bom-ref, the first copy winning
# and what the dropped copy holds still listed.
LRM = [{"name": "bomlens:layerRoot", "value": "true"}]
STM = [{"name": "bomlens:scan-target", "value": "true"}]
mg = [{"type": "application", "name": "L1", "bom-ref": "L1", "properties": LRM, "components": [
          {"type": "library", "name": "p", "bom-ref": "p", "version": "L1", "components": [{"type": "library", "name": "q", "bom-ref": "q"}]},
          {"type": "file", "name": "L1f", "bom-ref": "L1f", "components": [{"type": "library", "name": "z", "bom-ref": "z"}]}]},
      {"type": "application", "name": "L2", "bom-ref": "L2", "properties": LRM, "components": [
          {"type": "firmware", "name": "T2", "bom-ref": "T2", "properties": STM, "components": [
              {"type": "file", "name": "T2f", "bom-ref": "T2f"},
              {"type": "library", "name": "p", "bom-ref": "p", "version": "T2", "components": [{"type": "library", "name": "r", "bom-ref": "r"}]}]}]}]
got = server._source_packages(mg)
assert [(c["name"], c.get("version")) for c in got] == [
    ("L1f", None), ("p", "L1"), ("q", None), ("z", None), ("T2f", None), ("r", None)], got
assert "components" not in got[0], got[0]
# What a project of the engine's own source scan (or a module in it) holds is
# read as nested in it: a top-level copy wins, then the first copy, and what a
# dropped copy holds is still listed and counted.
SPM = [{"name": "bomlens:source-project", "value": "true"}]
mal = [{"name": "bomlens:malicious", "value": "true"}]
sp = {"components": [
    {"type": "application", "name": "P1", "bom-ref": "P1", "properties": SPM, "components": [
        {"type": "library", "name": "k", "bom-ref": "k", "version": "P1", "properties": mal,
         "components": [{"type": "library", "name": "a", "bom-ref": "a"}]},
        {"type": "application", "name": "m1", "bom-ref": "m1", "components": [
            {"type": "library", "name": "z", "bom-ref": "z", "version": "m1", "properties": mal}]}]},
    {"type": "application", "name": "P2", "bom-ref": "P2", "properties": SPM, "components": [
        {"type": "library", "name": "k", "bom-ref": "k", "version": "P2", "properties": mal,
         "components": [{"type": "library", "name": "b", "bom-ref": "b"}]},
        {"type": "library", "name": "z", "bom-ref": "z", "version": "P2", "properties": mal}]},
    {"type": "library", "name": "z", "bom-ref": "z", "version": "top", "properties": mal}]}
got = server._source_packages(sp["components"])
assert [(c["name"], c.get("version")) for c in got] == [("k", "P1"), ("a", None), ("b", None), ("z", "top")], got
assert [(c["name"], c.get("version")) for c in server._every_package(sp)] == [
    ("k", "P1"), ("a", None), ("b", None), ("z", "top")], server._every_package(sp)
# A model root with a top-level copy under its bom-ref: one row, the root's.
rd = {"bomFormat": "CycloneDX",
      "metadata": {"component": {"bom-ref": "pkg:huggingface/acme/m@1", "name": "acme/m", "version": "1", "type": "machine-learning-model",
                                 "properties": [{"name": "bomlens:assessment:overall", "value": "ok"}]}},
      "components": [{"bom-ref": "pkg:huggingface/acme/m@1", "name": "acme/m", "version": "1", "type": "machine-learning-model",
                      "properties": [{"name": "bomlens:assessment:overall", "value": "review"}]},
                     {"bom-ref": "d", "name": "ds", "type": "data", "properties": [{"name": "bomlens:dataset:collectedBy", "value": "hf"}]}]}
json.dump(rd, open(os.path.join(os.environ["SBOM_OUTPUT_DIR"], "nestrd_1.0_bom.json"), "w"))
d = server.sbom_summary("nestrd_1.0")
assert [r["name"] for r in d["componentList"]] == ["acme/m", "ds"], d["componentList"]
assert d["assessCounts"] == {"ok": 1, "conditional": 0, "caution": 0, "review": 0}, d["assessCounts"]
row = next(r for r in server.list_scans() if r["id"] == "nestrd_1.0")
assert row["components"] == 2 and server._diag_sbom_facts("nestrd_1.0")[0] == 2, row
os.remove(os.path.join(os.environ["SBOM_OUTPUT_DIR"], "nestrd_1.0_bom.json"))
# A model root holding a library: the root and what it holds, then the
# dataset, the same three in the summary, the Recent list and the diagnostics.
rn = {"bomFormat": "CycloneDX",
      "metadata": {"component": {"bom-ref": "m", "name": "acme/m", "version": "1", "type": "machine-learning-model",
                                 "components": [{"bom-ref": "lib", "name": "lib", "version": "1", "type": "library"}]}},
      "components": [{"bom-ref": "d", "name": "ds", "type": "data", "properties": [{"name": "bomlens:dataset:collectedBy", "value": "hf"}]}]}
json.dump(rn, open(os.path.join(os.environ["SBOM_OUTPUT_DIR"], "nestrn_1.0_bom.json"), "w"))
d = server.sbom_summary("nestrn_1.0")
row = next(r for r in server.list_scans() if r["id"] == "nestrn_1.0")
assert d["components"] == 3 and row["components"] == 3 and server._diag_sbom_facts("nestrn_1.0")[0] == 3, (d["components"], row)
assert row["project"] == "acme/m" and row["isAiScan"] is True, row
os.remove(os.path.join(os.environ["SBOM_OUTPUT_DIR"], "nestrn_1.0_bom.json"))
# An AI usage root is not a row, so the top-level copy under its bom-ref is
# listed; a model root's nested copy of a bom-ref wins over a top-level one;
# each nested component follows the component that holds it.
def ov(v):
    return [{"name": "bomlens:assessment:overall", "value": v}]
cases = (
    ("nestau_1.0",
     {"metadata": {"component": {"bom-ref": "U", "name": "gpt", "type": "machine-learning-model",
                                 "properties": [{"name": "bomlens:ai:usage", "value": "model"}]}},
      "components": [{"bom-ref": "U", "name": "gpt", "version": "1", "type": "machine-learning-model", "properties": ov("ok")},
                     {"bom-ref": "x", "name": "x", "version": "1", "type": "library"}]},
     ["gpt", "x"], {"ok": 1, "conditional": 0, "caution": 0, "review": 0}),
    ("nestrx_1.0",
     {"metadata": {"component": {"bom-ref": "R", "name": "root-m", "version": "1", "type": "machine-learning-model",
                                 "components": [{"bom-ref": "X", "name": "x-in-root", "version": "1",
                                                 "type": "machine-learning-model", "properties": ov("review")}]}},
      "components": [{"bom-ref": "X", "name": "x-top", "version": "1", "type": "machine-learning-model", "properties": ov("ok")}]},
     ["root-m", "x-in-root"], {"ok": 0, "conditional": 0, "caution": 0, "review": 1}),
    ("nestor_1.0",
     {"metadata": {"component": {"name": "app", "type": "application"}},
      "components": [{"bom-ref": "h1", "name": "h1", "type": "library", "components": [
                         {"bom-ref": "m1", "name": "m1", "type": "machine-learning-model"}]},
                     {"bom-ref": "m2", "name": "m2", "type": "machine-learning-model"}]},
     ["h1", "m1", "m2"], None),
)
for rid, doc, want, counts in cases:
    json.dump({"bomFormat": "CycloneDX", **doc}, open(os.path.join(os.environ["SBOM_OUTPUT_DIR"], rid + "_bom.json"), "w"))
    d = server.sbom_summary(rid)
    assert [r["name"] for r in d["componentList"]] == want, (rid, d["componentList"])
    if counts:
        assert d["assessCounts"] == counts, (rid, d["assessCounts"])
    row = next(r for r in server.list_scans() if r["id"] == rid)
    assert d["components"] == row["components"] == server._diag_sbom_facts(rid)[0] == len(want), (rid, row)
    os.remove(os.path.join(os.environ["SBOM_OUTPUT_DIR"], rid + "_bom.json"))
# A dataset root a collector marked, holding a library, with a
# top-level copy under its bom-ref: the root once, first, then what it holds,
# the same count in the summary, the Recent list and the diagnostics. A data
# root with no collector mark is the scanned item itself and is not counted.
dsr = {"bomFormat": "CycloneDX",
       "metadata": {"component": {"bom-ref": "ds", "name": "org/ds", "version": "1", "type": "data",
                                  "properties": [{"name": "bomlens:dataset:collectedBy", "value": "hf"}],
                                  "components": [{"bom-ref": "lib", "name": "lib", "version": "1", "type": "library"}]}},
       "components": [{"bom-ref": "ds", "name": "org/ds", "version": "1", "type": "data",
                       "properties": [{"name": "bomlens:dataset:collectedBy", "value": "hf"}]},
                      {"bom-ref": "p", "name": "p", "version": "1", "type": "library"}]}
for rid, doc, want in (("nestdr_1.0", dsr, 3),
                       ("nestdu_1.0", {**dsr, "metadata": {"component": {"bom-ref": "ds", "name": "org/ds", "type": "data"}}}, 2)):
    json.dump(doc, open(os.path.join(os.environ["SBOM_OUTPUT_DIR"], rid + "_bom.json"), "w"))
    got = (server.sbom_summary(rid)["components"],
           next(r for r in server.list_scans() if r["id"] == rid)["components"],
           server._diag_sbom_facts(rid)[0])
    assert got == (want, want, want), (rid, got)
    os.remove(os.path.join(os.environ["SBOM_OUTPUT_DIR"], rid + "_bom.json"))
ld["components"][0]["components"] = [dict(ld["components"][1])]
ld["components"][0]["properties"] = [{"name": "bomlens:layerRoot", "value": "true"}]
json.dump(ld, open(os.path.join(os.environ["SBOM_OUTPUT_DIR"], "nestld_1.0_bom.json"), "w"))
d = server.sbom_summary("nestld_1.0")
assert d["maliciousCount"] == 1, d.get("maliciousCount")
assert [r["name"] for r in d["componentList"]] == ["L", "p"], d["componentList"]
os.remove(os.path.join(os.environ["SBOM_OUTPUT_DIR"], "nestld_1.0_bom.json"))
bt = os.path.join(os.environ["SBOM_OUTPUT_DIR"], "nestbt_1.0")
os.makedirs(bt, exist_ok=True)
json.dump({"components": [{"name": "app", "type": "library", "components": [
    {"name": "cocoapods", "type": "library", "purl": "pkg:gem/cocoapods@1.15.2",
     "properties": [{"name": "bomlens:dependency-role", "value": "build-tool"}]}]}]},
    open(os.path.join(bt, "nestbt_1.0_bom.json"), "w"))
assert server._build_tool_purls("nestbt_1.0") == {server._norm_purl("pkg:gem/cocoapods@1.15.2")}
PY
then
    pass "nested components are rows and counted once by bom-ref, nested files stay with their component"
else
    fail "nested components missing from the rows or the counts (see assertion above)"
fi
rm -rf "$OUT/nestplain_1.0" "$OUT/nestbt_1.0"

# list_scans must count and label a scan the same way: a model that is only
# nested (the root is the application), nested data that no collector stamped
# (not listed: data of the component holding it, not an AI dataset), a
# collected nested dataset (listed), and a model listed once although it sits
# inside a part that holds a part of its own.
cat > "$OUT/aimo_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","metadata":{"component":{"name":"app","version":"9","type":"application"}},
 "components":[
   {"name":"layer","version":"1","type":"library","components":[
     {"name":"only-nested-model","version":"2","type":"machine-learning-model",
      "properties":[{"name":"bomlens:assessment:overall","value":"ok"}]},
     {"name":"plain-cfg","type":"data"},
     {"name":"coll-ds","type":"data","properties":[{"name":"bomlens:dataset:collectedBy","value":"hf"}]}]},
   {"name":"proj","version":"1","type":"application","properties":[{"name":"bomlens:source-project","value":"true"}],"components":[
     {"name":"holder-model","version":"1","type":"machine-learning-model",
      "properties":[{"name":"bomlens:assessment:overall","value":"review"}],
      "components":[{"name":"sub","version":"1","type":"application",
        "properties":[{"name":"bomlens:source-project","value":"true"}],
        "components":[{"name":"leaf","version":"1","type":"library"}]}]}]}
 ]}
JSON
cat > "$OUT/aimq_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","metadata":{"component":{"name":"app","version":"9","type":"application"}},
 "components":[{"name":"layer","version":"1","type":"library","components":[
   {"name":"only-nested-model","version":"2","type":"machine-learning-model"}]}]}
JSON
cat > "$OUT/aimp_1.0_bom.json" <<'JSON'
{"components":[{"name":"lib","type":"library","purl":"pkg:npm/lib@1","components":[{"name":"cfg","type":"data"}]}]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
s = server.sbom_summary("aimo_1.0")
names = [r["name"] for r in s["componentList"]]
assert names.count("only-nested-model") == 1 and names.count("holder-model") == 1, names
assert names.count("coll-ds") == 1 and "plain-cfg" not in names, names
assert s["assessCounts"] == {"ok": 1, "conditional": 0, "caution": 0, "review": 1}, s
row = next(r for r in server.list_scans() if r["id"] == "aimo_1.0")
assert row["isAiScan"] is True, row
assert row["project"] in ("only-nested-model", "holder-model"), row
only = next(r for r in server.list_scans() if r["id"] == "aimq_1.0")
assert only["isAiScan"] is True and only["project"] == "only-nested-model" and only["version"] == "2", only
assert row["components"] == s["components"], (row, s["components"])
plain = [r["name"] for r in server.sbom_summary("aimp_1.0")["componentList"]]
assert plain == ["lib"], plain
prow = next(r for r in server.list_scans() if r["id"] == "aimp_1.0")
assert prow["isAiScan"] is False and prow["components"] == 1, prow
PY
then
    pass "list_scans and sbom_summary agree on nested AI components; non-AI nested data stays out; no double listing"
else
    fail "nested AI listing in list_scans/sbom_summary is wrong (see assertion above)"
fi
rm -f "$OUT"/aimo_1.0_* "$OUT"/aimp_1.0_* "$OUT"/aimq_1.0_*
# One row per bom-ref: a nested model that shares its bom-ref with a top-level
# one is not listed again, and the row's assessment is the listed one's; a
# plain package written twice under one bom-ref is listed once.
cat > "$OUT/aimd_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","metadata":{"component":{"name":"app","version":"9","type":"application"}},
 "components":[
   {"bom-ref":"m","name":"top-m","version":"1","type":"machine-learning-model",
    "properties":[{"name":"bomlens:assessment:overall","value":"ok"}]},
   {"bom-ref":"p","name":"pkg","version":"1","type":"library"},
   {"name":"holder","version":"1","type":"library","components":[
     {"bom-ref":"m","name":"nested-m","version":"1","type":"machine-learning-model",
      "properties":[{"name":"bomlens:assessment:overall","value":"review"}]},
     {"bom-ref":"p","name":"pkg","version":"1","type":"library"}]}
 ]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
s = server.sbom_summary("aimd_1.0")
names = [r["name"] for r in s["componentList"]]
assert names == ["top-m", "pkg", "holder"], names
assert s["components"] == 3, s["components"]
assert s["assessCounts"] == {"ok": 1, "conditional": 0, "caution": 0, "review": 0}, s
row = next(r for r in server.list_scans() if r["id"] == "aimd_1.0")
assert row["components"] == 3 and server._diag_sbom_facts("aimd_1.0")[0] == 3, row
PY
then
    pass "one row per bom-ref: a nested model sharing a bom-ref is not listed again, its assessment is the listed one's"
else
    fail "a component written twice under one bom-ref is listed or counted twice"
fi
rm -f "$OUT"/aimd_1.0_*

echo "== sbom-tool-degraded property (sbom_summary) =="
# When entrypoint records the syft fallback as bomlens:sbom-tool-degraded, the
# summary must surface it (drives the Overview banner); absent -> None.
cat > "$OUT/deg_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","metadata":{"component":{"name":"deg","version":"1.0"},"properties":[{"name":"bomlens:sbom-tool-degraded","value":"disk-space"}]},"components":[{"name":"flask","version":"2.0","type":"library","purl":"pkg:pypi/flask@2.0"}]}
JSON
cat > "$OUT/clean_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","metadata":{"component":{"name":"clean","version":"1.0"}},"components":[{"name":"flask","version":"2.0","type":"library","purl":"pkg:pypi/flask@2.0"}]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
assert server.sbom_summary("deg_1.0")["sbomToolDegraded"] == "disk-space"
assert server.sbom_summary("clean_1.0")["sbomToolDegraded"] is None
PY
then
    pass "sbomToolDegraded surfaced from metadata (None when absent)"
else
    fail "sbomToolDegraded not surfaced correctly"
fi
rm -f "$OUT"/deg_1.0_* "$OUT"/clean_1.0_*

echo "== registry-refused property (sbom_summary) =="
# A stage 1 SBOM written although the registry refused some downloads carries
# bomlens:registry-refused; the summary passes on only the value the scanner
# writes (drives the Overview notice), and None otherwise.
cat > "$OUT/rref_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","metadata":{"component":{"name":"rref","version":"1.0"},"properties":[{"name":"bomlens:registry-refused","value":"registry-auth"}]},"components":[{"name":"flask","version":"2.0","type":"library","purl":"pkg:pypi/flask@2.0"}]}
JSON
cat > "$OUT/rrefodd_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","metadata":{"component":{"name":"rrefodd","version":"1.0"},"properties":[{"name":"bomlens:registry-refused","value":"<script>"}]},"components":[]}
JSON
cat > "$OUT/rrefclean_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","metadata":{"component":{"name":"rrefclean","version":"1.0"}},"components":[]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
assert server.sbom_summary("rref_1.0")["registryRefused"] == "registry-auth"
assert server.sbom_summary("rrefodd_1.0")["registryRefused"] is None
assert server.sbom_summary("rrefclean_1.0")["registryRefused"] is None
PY
then
    pass "registryRefused surfaced from metadata (only registry-auth, None otherwise)"
else
    fail "registryRefused not surfaced correctly"
fi
rm -f "$OUT"/rref_1.0_* "$OUT"/rrefodd_1.0_* "$OUT"/rrefclean_1.0_*

echo "== version source (sbom_summary) =="
# Versions read from an installed Python environment or from the lock file npm
# wrote at install at the scan root are "installed"; an offline npm install
# from npm's cache is "npm-cache"; an installed lock in a subfolder only, or
# nothing, is None.
vs_bom() {  # <run> <metadata.properties JSON>
    printf '{"bomFormat":"CycloneDX","metadata":{"component":{"name":"%s","version":"1.0"},"properties":%s},"components":[]}\n' "$1" "$2" > "$OUT/$1_1.0_bom.json"
}
vs_bom vsvenv '[{"name":"bomlens:python-environment","value":".venv"}]'
vs_bom vsnode '[{"name":"bomlens:node-lock-source","value":"node_modules/.package-lock.json"}]'
vs_bom vssub '[{"name":"bomlens:node-lock-source","value":"web/node_modules/.package-lock.json"}]'
vs_bom vscache '[{"name":"bomlens:prep-step-applied","value":"npm-offline-cache"}]'
vs_bom vsnone '[]'
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
assert server.sbom_summary("vsvenv_1.0")["versionSource"] == "installed"
assert server.sbom_summary("vsnode_1.0")["versionSource"] == "installed"
assert server.sbom_summary("vssub_1.0")["versionSource"] is None
assert server.sbom_summary("vscache_1.0")["versionSource"] == "npm-cache"
assert server.sbom_summary("vsnone_1.0")["versionSource"] is None
PY
then
    pass "versionSource: installed environment or root installed lock, npm cache, None otherwise"
else
    fail "versionSource not surfaced correctly"
fi
rm -f "$OUT"/vsvenv_1.0_* "$OUT"/vsnode_1.0_* "$OUT"/vssub_1.0_* "$OUT"/vscache_1.0_* "$OUT"/vsnone_1.0_*

echo "== credential masking: a long input without a closing @ stays fast, the same strings are masked =="
# The userinfo pattern backtracked over every colon of a long input (16,000 colons
# took two seconds). It must stay linear, and it must still mask what it did before.
if python3 - "$ROOT_DIR" <<'PY'
import sys, os, time
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
for text, want in [
    ("clone https://user:pw@host/x", "clone https://***@host/x"),
    ("clone https://us:er:pw@host/x", "clone https://***@host/x"),
    ("clone https://tok@host/x", "clone https://***@host/x"),
    ("clone git@github.com:o/r.git", "clone git@github.com:o/r.git"),
]:
    got = server._mask_credentials(text)
    assert got == want, (text, got, want)
for hostile in ("://" + "a:" * 40000, "://" + "a:" * 20000 + "b", "://" + ":" * 40000):
    t = time.time()
    server._mask_credentials(hostile)
    assert time.time() - t < 1.0, "masking a hostile line took %.2fs" % (time.time() - t)
PY
then
    pass "userinfo masking keeps its results and is linear on a line full of colons"
else
    fail "credential masking changed or is slow on a hostile line"
fi

echo "== detection property (sbom_summary) =="
# A scan that read a lock file records bomlens:detection=static; the summary shows
# it with the lock file's name. The property can come from a supplier's SBOM, so
# any other value is dropped and the source must look like a file name.
cat > "$OUT/det_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","metadata":{"component":{"name":"det","version":"1.0"},"properties":[{"name":"bomlens:detection","value":"static"},{"name":"bomlens:detection-source","value":"package-lock.json"}]},"components":[{"name":"flask","version":"2.0","type":"library","purl":"pkg:pypi/flask@2.0"}]}
JSON
cat > "$OUT/detbad_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","metadata":{"component":{"name":"detbad","version":"1.0"},"properties":[{"name":"bomlens:detection","value":"<b>x</b>"},{"name":"bomlens:detection-source","value":"<img src=x>"}]},"components":[{"name":"flask","version":"2.0","type":"library","purl":"pkg:pypi/flask@2.0"}]}
JSON
cat > "$OUT/detsrc_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","metadata":{"component":{"name":"detsrc","version":"1.0"},"properties":[{"name":"bomlens:detection","value":"static"},{"name":"bomlens:detection-source","value":"<img src=x>"}]},"components":[{"name":"flask","version":"2.0","type":"library","purl":"pkg:pypi/flask@2.0"}]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
s = server.sbom_summary("det_1.0")
assert s["detection"] == "static" and s["detectionSource"] == "package-lock.json"
b = server.sbom_summary("detbad_1.0")
assert b["detection"] is None and b["detectionSource"] is None
c = server.sbom_summary("detsrc_1.0")
assert c["detection"] == "static" and c["detectionSource"] is None
PY
then
    pass "detection surfaced from metadata, only the value this scan writes, source cut to a file-name shape"
else
    fail "detection not surfaced correctly"
fi
rm -f "$OUT"/det_1.0_* "$OUT"/detbad_1.0_* "$OUT"/detsrc_1.0_*

echo "== build-tool-choice property (sbom_summary) =="
mkdir -p "$OUT"
echo '{"bomFormat":"CycloneDX","metadata":{"component":{"name":"btc","version":"1.0"},"properties":[{"name":"bomlens:build-tool-choice","value":"gradle"},{"name":"bomlens:build-tool-choice-why","value":"pom.xml and build.gradle both found; Gradle is the default (--build-tool maven reads pom.xml instead)"}]},"components":[]}' > "$OUT/btc_1.0_bom.json"
echo '{"bomFormat":"CycloneDX","metadata":{"component":{"name":"btcbad","version":"1.0"},"properties":[{"name":"bomlens:build-tool-choice","value":"<b>x</b>"},{"name":"bomlens:build-tool-choice-why","value":"<img src=x>"}]},"components":[]}' > "$OUT/btcbad_1.0_bom.json"
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
s = server.sbom_summary("btc_1.0")
assert s["buildToolChoice"] == "gradle" and s["buildToolChoiceWhy"].startswith("pom.xml and build.gradle"), s
b = server.sbom_summary("btcbad_1.0")
assert b["buildToolChoice"] is None and b["buildToolChoiceWhy"] is None, b
PY
then
    pass "build tool choice surfaced from metadata, only maven or gradle, reason cut to plain characters"
else
    fail "build tool choice not surfaced correctly"
fi
rm -f "$OUT"/btc_1.0_* "$OUT"/btcbad_1.0_*

echo "== pipeline-step-failed property (sbom_summary) =="
# mark_pipeline_warning (docker/lib/pipeline-step.sh) appends one
# bomlens:pipeline-step-failed property per failed best-effort step, so the
# same name can repeat; sbom_summary must collect all of them, not just the
# first. A document with none must surface an empty list, not a missing key.
cat > "$OUT/pipefail_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","metadata":{"component":{"name":"pipefail","version":"1.0"},"properties":[{"name":"bomlens:pipeline-step-failed","value":"enrich-cpe"},{"name":"bomlens:pipeline-step-failed","value":"generate-notice"}]},"components":[{"name":"flask","version":"2.0","type":"library","purl":"pkg:pypi/flask@2.0"}]}
JSON
cat > "$OUT/pipeok_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","metadata":{"component":{"name":"pipeok","version":"1.0"}},"components":[{"name":"flask","version":"2.0","type":"library","purl":"pkg:pypi/flask@2.0"}]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
assert server.sbom_summary("pipefail_1.0")["pipelineStepsFailed"] == ["enrich-cpe", "generate-notice"]
assert server.sbom_summary("pipeok_1.0")["pipelineStepsFailed"] == []
PY
then
    pass "pipelineStepsFailed collects every occurrence (empty list when none)"
else
    fail "pipelineStepsFailed not surfaced correctly"
fi
rm -f "$OUT"/pipefail_1.0_* "$OUT"/pipeok_1.0_*

echo "== pipeline-step-failed: dedup, per-id cap, and list cap (untrusted input) =="
# On an --analyze run this property comes from a supplier's document, so it is
# untrusted: mark_pipeline_warning can record the same step twice (a
# re-analyzed document), a step id could be arbitrarily long, and there is no
# limit on how many distinct ids a document could carry. sbom_summary must
# dedupe (order preserved), cap one id's length, and cap the list length while
# counting the rest.
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os, json
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

out_dir = os.environ["SBOM_OUTPUT_DIR"]
long_value = "x" * 300
props = (
    [{"name": "bomlens:pipeline-step-failed", "value": "enrich-cpe"}] * 2
    + [{"name": "bomlens:pipeline-step-failed", "value": long_value}]
    + [{"name": "bomlens:pipeline-step-failed", "value": f"step-{i}"} for i in range(25)]
)
with open(os.path.join(out_dir, "pipebig_1.0_bom.json"), "w") as f:
    json.dump(
        {
            "bomFormat": "CycloneDX",
            "metadata": {"component": {"name": "pipebig", "version": "1.0"}, "properties": props},
            "components": [{"name": "flask", "version": "2.0", "type": "library", "purl": "pkg:pypi/flask@2.0"}],
        },
        f,
    )

summary = server.sbom_summary("pipebig_1.0")
steps = summary["pipelineStepsFailed"]
# 27 distinct values in (enrich-cpe once deduped + the long one + 25 step-N),
# capped to 20; the other 7 are counted, not shown.
assert steps.count("enrich-cpe") == 1, steps
assert len(steps) == 20, steps
assert summary["pipelineStepsFailedMore"] == 7, summary["pipelineStepsFailedMore"]
assert len(steps[1]) == 100, len(steps[1])
PY
then
    pass "pipelineStepsFailed dedupes, caps id length at 100 and the list at 20"
else
    fail "pipelineStepsFailed untrusted-input handling is wrong (see assertion above)"
fi
rm -f "$OUT"/pipebig_1.0_*

echo "== sbom-oversized property (sbom_summary) =="
# When entrypoint.sh's size-cap check stamps bomlens:sbom-oversized, the
# summary must surface it too; absent -> None.
cat > "$OUT/big_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","metadata":{"component":{"name":"big","version":"1.0"},"properties":[{"name":"bomlens:sbom-oversized","value":"104857601 bytes"}]},"components":[{"name":"flask","version":"2.0","type":"library","purl":"pkg:pypi/flask@2.0"}]}
JSON
cat > "$OUT/small_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","metadata":{"component":{"name":"small","version":"1.0"}},"components":[{"name":"flask","version":"2.0","type":"library","purl":"pkg:pypi/flask@2.0"}]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
assert server.sbom_summary("big_1.0")["sbomOversizedBytes"] == "104857601 bytes"
assert server.sbom_summary("small_1.0")["sbomOversizedBytes"] is None
PY
then
    pass "sbomOversizedBytes surfaced from metadata (None when absent)"
else
    fail "sbomOversizedBytes not surfaced correctly"
fi
rm -f "$OUT"/big_1.0_* "$OUT"/small_1.0_*

echo "== stale upload sweep: TTL-expired uploads are removed, active/young ones are not =="
UPDIR="$OUT/.uploads"
mkdir -p "$UPDIR"
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os, time
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

old_token = "a" * 32
active_token = "b" * 32
young_token = "c" * 32
junk_name = "not-a-token-dir"

for name in (old_token, active_token, young_token, junk_name):
    d = os.path.join(server.UPLOAD_DIR, name)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "f"), "w") as f:
        f.write("x")

now = time.time()
old_mtime = now - server.UPLOAD_TTL_SECONDS - 3600
young_mtime = now - 60
for name in (old_token, active_token, junk_name):
    os.utime(os.path.join(server.UPLOAD_DIR, name), (old_mtime, old_mtime))
os.utime(os.path.join(server.UPLOAD_DIR, young_token), (young_mtime, young_mtime))

server._active_upload_tokens.add(active_token)
server._sweep_stale_uploads(now=now)

assert not os.path.isdir(os.path.join(server.UPLOAD_DIR, old_token)), \
    "expired inactive upload was not swept"
assert os.path.isdir(os.path.join(server.UPLOAD_DIR, active_token)), \
    "active upload was wrongly swept despite being expired"
assert os.path.isdir(os.path.join(server.UPLOAD_DIR, young_token)), \
    "young upload was wrongly swept"
assert os.path.isdir(os.path.join(server.UPLOAD_DIR, junk_name)), \
    "an unrecognized directory name was wrongly swept"

# Throttling: a sweep call inside the throttle window must be a no-op, even
# with a fresh TTL-expired entry sitting there ready to be removed.
new_stale = "d" * 32
d = os.path.join(server.UPLOAD_DIR, new_stale)
os.makedirs(d, exist_ok=True)
stale_mtime = now - server.UPLOAD_TTL_SECONDS - 3600
os.utime(d, (stale_mtime, stale_mtime))
server._sweep_stale_uploads(now=now + 1)
assert os.path.isdir(d), "sweep ran again inside its throttle window"
server._sweep_stale_uploads(now=now + server._UPLOAD_SWEEP_INTERVAL_SECONDS + 1)
assert not os.path.isdir(d), "sweep did not run again once the throttle window elapsed"

# Boundary shapes for _UPLOAD_ENTRY_RE, past the throttle window above: a
# git-clone scratch dir IS swept (same rules as an upload token); a too-short
# hex string, an uppercase one, and a name carrying a trailing newline are all
# left alone -- the last one is the regression check for match()+"$" silently
# accepting "token\n" that fullmatch() closes.
later = now + 3 * server._UPLOAD_SWEEP_INTERVAL_SECONDS
git_token = "git-" + "e" * 16
short_hex = "a" * 31
upper_hex = "A" * 32
newline_name = "a" * 32 + "\n"
newline_created = False
for name in (git_token, short_hex, upper_hex, newline_name):
    try:
        entry = os.path.join(server.UPLOAD_DIR, name)
        os.makedirs(entry, exist_ok=True)
        os.utime(entry, (stale_mtime, stale_mtime))
        if name == newline_name:
            newline_created = True
    except OSError:
        pass  # newline_name may not be creatable on every filesystem
server._sweep_stale_uploads(now=later)
assert not os.path.isdir(os.path.join(server.UPLOAD_DIR, git_token)), \
    "an expired git-clone scratch dir was not swept"
assert os.path.isdir(os.path.join(server.UPLOAD_DIR, short_hex)), \
    "a too-short hex name was wrongly swept"
assert os.path.isdir(os.path.join(server.UPLOAD_DIR, upper_hex)), \
    "an uppercase-hex name was wrongly swept (regex is lowercase-only)"
if newline_created:
    assert os.path.isdir(os.path.join(server.UPLOAD_DIR, newline_name)), \
        "a name with a trailing newline was wrongly swept (match()+'$' vs fullmatch() regression)"
else:
    raise AssertionError("test setup: could not create a directory with a trailing newline "
                          "in its name on this filesystem -- the fullmatch() regression check "
                          "above did not run; investigate rather than silently skip")
PY
then
    pass "stale upload sweep: TTL-expired+inactive removed, active/young/unrecognized kept, throttled"
else
    fail "stale upload sweep behaved incorrectly"
fi
rm -rf "$UPDIR"

echo "== /scans caching: unchanged BOM reuses the cached row, changed BOM recomputes =="
cat > "$OUT/cache1_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","metadata":{"component":{"name":"cache1","version":"1.0"}},"components":[{"name":"flask","version":"2.0","type":"library","purl":"pkg:pypi/flask@2.0"}]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os, json
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

bom_path = os.path.join(server.OUTPUT_DIR, "cache1_1.0_bom.json")

scans1 = server.list_scans()
row1 = next((s for s in scans1 if s["id"] == "cache1_1.0"), None)
assert row1 is not None, "scan not listed on first call"
assert row1["components"] == 1, "first parse: wrong component count (%r)" % (row1,)

# Preserve mtime AND size, then corrupt the JSON (the cache key is (mtime_ns,
# size), not mtime alone, so the replacement must match the original's byte
# length or this would just be exercising cache invalidation, not a hit). A
# correct cache must return the cached row without re-reading this file: if
# it tried, the entry would silently vanish (add_scan swallows JSONDecodeError).
st = os.stat(bom_path)
mtime_ns = st.st_mtime_ns
corrupt = ("not json " * 30)[: st.st_size].ljust(st.st_size, "x")
with open(bom_path, "w") as f:
    f.write(corrupt)
assert os.path.getsize(bom_path) == st.st_size, "test setup: corrupted content changed size"
# ns=, not the float-seconds form: st_mtime (float) loses the sub-second
# precision st_mtime_ns has, so round-tripping through it would silently
# produce a DIFFERENT nanosecond value than the original -- exactly the kind
# of drift the server's cache key (st_mtime_ns, size) is deliberately precise
# enough to no longer treat as "unchanged".
os.utime(bom_path, ns=(mtime_ns, mtime_ns))

scans2 = server.list_scans()
row2 = next((s for s in scans2 if s["id"] == "cache1_1.0"), None)
assert row2 is not None, "cached row vanished after the file was corrupted at the same (mtime, size)"
assert row2 == row1, "cached row content changed even though (mtime, size) did not"

# Now really change the file and bump its mtime: the cache must invalidate.
with open(bom_path, "w") as f:
    json.dump({
        "bomFormat": "CycloneDX",
        "metadata": {"component": {"name": "cache1", "version": "1.0"}},
        "components": [
            {"name": "flask", "version": "2.0", "type": "library", "purl": "pkg:pypi/flask@2.0"},
            {"name": "lodash", "version": "4.0", "type": "library", "purl": "pkg:npm/lodash@4.0"},
        ],
    }, f)
os.utime(bom_path, ns=(mtime_ns + 5_000_000_000, mtime_ns + 5_000_000_000))

scans3 = server.list_scans()
row3 = next((s for s in scans3 if s["id"] == "cache1_1.0"), None)
assert row3 is not None, "scan missing after a real content change"
assert row3["components"] == 2, "cache did not invalidate after the mtime changed (%r)" % (row3,)
PY
then
    pass "/scans row cache: reused when unchanged, invalidated on a real mtime-bearing change"
else
    fail "/scans row caching behaved incorrectly"
fi
rm -f "$OUT/cache1_1.0_bom.json"

echo "== /scans order: scans finishing within one second keep their real order under the cap =="
# generatedAt is whole seconds. When more scans than the cap end in the same
# second, the newest of them (here a refused run) must still be listed first,
# not dropped by whatever order the directory listing happened to return.
TIEOUT="$WORK/tie-out"; mkdir -p "$TIEOUT"
if SBOM_OUTPUT_DIR="$TIEOUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os, json
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

base_ns = 1_700_000_000 * 1_000_000_000
total = server.RECENT_SCANS_CAP + 5
order = [None] * total
# Created in an order unlike the time order, so neither the names nor the
# directory listing can stand in for the stamps.
for n in range(total):
    i = (n * 7) % total  # this run's place in time; 7 is coprime with total
    rid = "tie%02d_1.0" % n
    d = os.path.join(server.OUTPUT_DIR, rid)
    os.makedirs(d)
    if i == total - 1:
        p = os.path.join(d, rid + "_bom.refused.json")
        with open(os.path.join(d, server.SCANMETA_NAME), "w") as f:
            json.dump({"project": "tie", "version": "1.0",
                       "declarationRefused": {"reasons": ["r"]}}, f)
    else:
        p = os.path.join(d, rid + "_bom.json")
    with open(p, "w") as f:
        json.dump({"bomFormat": "CycloneDX", "metadata": {"component": {"name": rid}}}, f)
    stamp = base_ns + (i + 1) * 1_000_000  # same second, 1 ms apart
    os.utime(p, ns=(stamp, stamp))
    order[i] = rid
newest_first = order[::-1]
for _ in range(2):  # the second walk serves cached rows
    rows = server.list_scans()
    assert len(rows) == server.RECENT_SCANS_CAP, len(rows)
    assert {r["generatedAt"] for r in rows} == {1_700_000_000}, rows
    assert [r["id"] for r in rows] == newest_first[: server.RECENT_SCANS_CAP], [r["id"] for r in rows]
    assert rows[0].get("refused") is True, rows[0]
PY
then
    pass "/scans lists same-second scans newest first and keeps the newest inside the cap"
else
    fail "/scans ordered same-second scans by directory order"
fi
rm -rf "$TIEOUT"

echo "== /scans caching: a Trivy report written after the BOM is still picked up =="
# A scan in progress is listed here too (list_scans walks the whole OUTPUT_DIR,
# not just finished runs), and Trivy finishes after the BOM's own enrichment
# steps are done writing to it. A request landing in that exact gap must not
# freeze maxSeverity at null forever once security_summary has something to say.
mkdir -p "$OUT/secrace_1.0"
cat > "$OUT/secrace_1.0/secrace_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","metadata":{"component":{"name":"secrace","version":"1.0"}},"components":[{"name":"flask","version":"2.0","type":"library","purl":"pkg:pypi/flask@2.0"}]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os, json
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

scans1 = server.list_scans()
row1 = next((s for s in scans1 if s["id"] == "secrace_1.0"), None)
assert row1 is not None, "scan not listed before its security report exists"
assert row1["maxSeverity"] is None, "maxSeverity should be null with no security report yet (%r)" % (row1,)

# Write the security report. This does not touch the BOM at all (no reason
# to: writing a sibling file has no bearing on the BOM's own mtime) -- which
# is exactly the real ordering this test exists to cover: Trivy runs and
# writes _security.json after the BOM's enrichment steps already finished.
# If sec_sig were missing from the cache key, only bom_sig would still be
# unchanged here, so this file's absence from the key is what this test
# actually exercises -- do not re-touch bom_path's mtime as a "safety" step,
# that would silently change bom_sig instead and make the test pass for the
# wrong reason.
sec = {"Results": [{"Vulnerabilities": [{"Severity": "CRITICAL", "VulnerabilityID": "CVE-2024-0001"}]}]}
with open(os.path.join(server.OUTPUT_DIR, "secrace_1.0", "secrace_1.0_security.json"), "w") as f:
    json.dump(sec, f)

scans2 = server.list_scans()
row2 = next((s for s in scans2 if s["id"] == "secrace_1.0"), None)
assert row2 is not None, "scan missing after its security report was written"
assert row2["maxSeverity"] == "CRITICAL", \
    "cache did not pick up the security report written after the BOM (%r)" % (row2,)
PY
then
    pass "/scans row cache: a security report written after the BOM is picked up, not stuck at the pre-Trivy row"
else
    fail "/scans row cache missed a security report written after the BOM"
fi
rm -rf "$OUT/secrace_1.0"

echo "== /scans caching: legacy flat and run-subfolder layouts sharing an id do not clobber each other =="
# list_scans() lists a legacy flat OUTPUT_DIR/foo_1.0_bom.json AND a run
# subfolder OUTPUT_DIR/foo_1.0/foo_1.0_bom.json under the SAME id "foo_1.0" if
# both exist (a pre-upgrade scan plus a fresh re-scan of the same
# project/version). A cache keyed by run_id alone would let one call's
# add_scan() overwrite the other's cache slot, so the wrong row is served.
cat > "$OUT/dup_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","metadata":{"component":{"name":"dup-flat","version":"1.0"}},"components":[{"name":"a","version":"1","type":"library","purl":"pkg:pypi/a@1"}]}
JSON
mkdir -p "$OUT/dup_1.0"
cat > "$OUT/dup_1.0/dup_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","metadata":{"component":{"name":"dup-folder","version":"1.0"}},"components":[{"name":"a","version":"1","type":"library","purl":"pkg:pypi/a@1"},{"name":"b","version":"1","type":"library","purl":"pkg:pypi/b@1"}]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

for _ in range(2):  # twice: once cold, once with both cache slots populated
    rows = [s for s in server.list_scans() if s["id"] == "dup_1.0"]
    assert len(rows) == 2, "expected both the flat and the subfolder row, got %r" % (rows,)
    projects = sorted(r["project"] for r in rows)
    assert projects == ["dup-flat", "dup-folder"], \
        "one layout's row was replaced by the other's (%r)" % (rows,)
    counts = sorted(r["components"] for r in rows)
    assert counts == [1, 2], "component counts got mixed up between the two rows (%r)" % (rows,)
PY
then
    pass "/scans: flat-layout and subfolder-layout rows for the same id stay distinct across repeated calls"
else
    fail "flat and subfolder layouts sharing an id clobbered each other's cached row"
fi
rm -f "$OUT/dup_1.0_bom.json"
rm -rf "$OUT/dup_1.0"

echo "== direct/transitive scope with an empty root dependsOn (cdxgen quirk) =="
# Regression: cdxgen sometimes emits the root component with an EMPTY dependsOn
# and floats the real direct deps as nodes nothing depends on. sbom_summary must
# still count them as direct (was 0/N before the _scope_index fallback fix).
cat > "$OUT/dep_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX",
 "metadata":{"component":{"name":"dep","version":"1.0","type":"application","bom-ref":"root"}},
 "components":[
   {"name":"app","version":"1","type":"library","purl":"pkg:maven/x/app@1","bom-ref":"pkg:maven/x/app@1"},
   {"name":"lib","version":"1","type":"library","purl":"pkg:maven/x/lib@1","bom-ref":"pkg:maven/x/lib@1"}],
 "dependencies":[
   {"ref":"root","dependsOn":[]},
   {"ref":"pkg:maven/x/app@1","dependsOn":["pkg:maven/x/lib@1"]},
   {"ref":"pkg:maven/x/lib@1","dependsOn":[]}]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
s = server.sbom_summary("dep_1.0")
assert s["directCount"] == 1, s            # app: nothing depends on it -> direct
assert s["transitiveCount"] == 1, s        # lib: pulled in by app -> transitive
rows = {r["name"]: r for r in s["componentList"]}
assert rows["app"]["scope"] == "direct", rows["app"]
assert rows["lib"]["scope"] == "transitive", rows["lib"]
PY
then
    pass "empty-root dependsOn falls back to orphan roots (direct counted, not 0)"
else
    fail "direct/transitive scope wrong for an empty-root graph"
fi
rm -f "$OUT"/dep_1.0_*

echo "== IMAGE scan with the product root over the scanned image (bomlens:scan-target) =="
# stamp-metadata.sh --keep-target: metadata.component is the product root from
# --project/--version, the scanned image moves to components[0] marked
# bomlens:scan-target=true, root -> image -> what the image holds. The image is
# not one of its own packages, and its children are the direct dependencies.
mkdir -p "$OUT/img_1.0" "$OUT/imgflat_1.0" "$OUT/imgold_1.0" "$OUT/imgmerge_1.0"
# A merge of an image and a binary scan carries both targets, and a library
# marked as a target is not one (artifact types only, as validate-sbom.sh).
cat > "$OUT/imgmerge_1.0/imgmerge_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX",
 "metadata":{"component":{"name":"imgmerge","version":"1.0","type":"application","bom-ref":"srv"}},
 "components":[
   {"name":"nginx","version":"1.27","type":"container","bom-ref":"img","properties":[{"name":"bomlens:scan-target","value":"true"}]},
   {"name":"app","version":"2","type":"file","bom-ref":"bin","properties":[{"name":"bomlens:scan-target","value":"true"}]},
   {"name":"zlib","version":"1.3","type":"library","purl":"pkg:deb/debian/zlib@1.3","bom-ref":"z","properties":[{"name":"bomlens:scan-target","value":"true"}]},
   {"name":"libc6","version":"2.36","type":"library","purl":"pkg:deb/debian/libc6@2.36","bom-ref":"c"}],
 "dependencies":[{"ref":"srv","dependsOn":["img","bin"]},{"ref":"img","dependsOn":["z","c"]}]}
JSON
cat > "$OUT/img_1.0/img_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX",
 "metadata":{"component":{"name":"img","version":"1.0","type":"container","bom-ref":"bomlens-root:img@1.0"}},
 "components":[
   {"name":"nginx","version":"1.27","type":"container","bom-ref":"pkg:oci/nginx@sha256%3Aabc",
    "purl":"pkg:oci/nginx@sha256%3Aabc","properties":[{"name":"bomlens:scan-target","value":"true"}]},
   {"name":"openssl","version":"3.0","type":"library","purl":"pkg:deb/debian/openssl@3.0","bom-ref":"pkg:deb/debian/openssl@3.0"},
   {"name":"libc6","version":"2.36","type":"library","purl":"pkg:deb/debian/libc6@2.36","bom-ref":"pkg:deb/debian/libc6@2.36"}],
 "dependencies":[
   {"ref":"bomlens-root:img@1.0","dependsOn":["pkg:oci/nginx@sha256%3Aabc"]},
   {"ref":"pkg:oci/nginx@sha256%3Aabc","dependsOn":["pkg:deb/debian/openssl@3.0"]},
   {"ref":"pkg:deb/debian/openssl@3.0","dependsOn":["pkg:deb/debian/libc6@2.36"]}]}
JSON
# Flat image SBOM: the scanner wrote no graph, so the stamp made the image
# depend on every component; that is no graph to classify, as before the move.
cat > "$OUT/imgflat_1.0/imgflat_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX",
 "metadata":{"component":{"name":"imgflat","version":"1.0","type":"container","bom-ref":"bomlens-root:imgflat@1.0"}},
 "components":[
   {"name":"alpine","version":"3.20","type":"container","bom-ref":"alpine:3.20",
    "properties":[{"name":"bomlens:scan-target","value":"true"}]},
   {"name":"musl","version":"1.2","type":"library","purl":"pkg:apk/alpine/musl@1.2","bom-ref":"pkg:apk/alpine/musl@1.2"},
   {"name":"zlib","version":"1.3","type":"library","purl":"pkg:apk/alpine/zlib@1.3","bom-ref":"pkg:apk/alpine/zlib@1.3"}],
 "dependencies":[
   {"ref":"bomlens-root:imgflat@1.0","dependsOn":["alpine:3.20"]},
   {"ref":"alpine:3.20","dependsOn":["pkg:apk/alpine/musl@1.2","pkg:apk/alpine/zlib@1.3"]}]}
JSON
# The same image scanned before the move (no marker): the root is the image.
cat > "$OUT/imgold_1.0/imgold_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX",
 "metadata":{"component":{"name":"imgold","version":"1.0","type":"container","bom-ref":"pkg:oci/nginx@sha256%3Aabc"}},
 "components":[
   {"name":"openssl","version":"3.0","type":"library","purl":"pkg:deb/debian/openssl@3.0","bom-ref":"pkg:deb/debian/openssl@3.0"},
   {"name":"libc6","version":"2.36","type":"library","purl":"pkg:deb/debian/libc6@2.36","bom-ref":"pkg:deb/debian/libc6@2.36"}],
 "dependencies":[
   {"ref":"pkg:oci/nginx@sha256%3Aabc","dependsOn":["pkg:deb/debian/openssl@3.0"]},
   {"ref":"pkg:deb/debian/openssl@3.0","dependsOn":["pkg:deb/debian/libc6@2.36"]}]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
OUT = os.environ["SBOM_OUTPUT_DIR"]
# The runs that wrote the scan-target marks (sp_marks_target).
for run, mode in (("img_1.0", "IMAGE"), ("imgflat_1.0", "IMAGE"), ("imgmerge_1.0", "MERGE")):
    server.write_scanmeta(os.path.join(OUT, run), {"source": "image", "mode": mode})
    server.record_file_mode(server.run_file(os.path.basename(os.path.join(OUT, run)), "_bom.json"), mode)
s = server.sbom_summary("img_1.0")
assert s["components"] == 2, s["components"]
names = sorted(r["name"] for r in s["componentList"])
assert names == ["libc6", "openssl"], names
assert s["directCount"] == 1 and s["transitiveCount"] == 1, s
rows = {r["name"]: r for r in s["componentList"]}
assert rows["openssl"]["scope"] == "direct", rows["openssl"]
assert rows["libc6"]["scope"] == "transitive", rows["libc6"]
assert s["componentType"] == "container", s["componentType"]
assert s["scanTarget"] == {"name": "nginx", "version": "1.27", "type": "container",
                           "purl": "pkg:oci/nginx@sha256%3Aabc"}, s["scanTarget"]
scans = {r["id"]: r for r in server.list_scans()}
row = scans["img_1.0"]
assert row["project"] == "img" and row["version"] == "1.0", row
assert row["components"] == 2 and row["componentType"] == "container", row
assert server._diag_sbom_facts("img_1.0")[0] == 2

f = server.sbom_summary("imgflat_1.0")
assert f["components"] == 2, f
assert f["directCount"] == 0 and f["transitiveCount"] == 0, f
assert not any("scope" in r for r in f["componentList"]), f["componentList"]
assert f["scanTarget"] == {"name": "alpine", "version": "3.20", "type": "container"}, f["scanTarget"]
assert scans["imgflat_1.0"]["components"] == 2, scans["imgflat_1.0"]

m = server.sbom_summary("imgmerge_1.0")
assert m["components"] == 2, m["components"]
assert sorted(r["name"] for r in m["componentList"]) == ["libc6", "zlib"], m["componentList"]
assert m["scanTarget"] is None, m["scanTarget"]
assert scans["imgmerge_1.0"]["components"] == 2, scans["imgmerge_1.0"]
assert server._diag_sbom_facts("imgmerge_1.0")[0] == 2

# Without the marker (older scans, ANALYZE, MERGE) the document reads as before.
o = server.sbom_summary("imgold_1.0")
assert o["components"] == 2 and o["scanTarget"] is None, o
assert o["directCount"] == 1 and o["transitiveCount"] == 1, o
assert scans["imgold_1.0"]["components"] == 2, scans["imgold_1.0"]
PY
then
    pass "scan target kept out of counts and rows, its children direct, flat image SBOM unscoped, scanTarget reported"
else
    fail "IMAGE SBOM with a scan-target component summarized wrongly (see assertion above)"
fi
rm -rf "$OUT/img_1.0" "$OUT/imgflat_1.0" "$OUT/imgold_1.0" "$OUT/imgmerge_1.0"

echo "== source tree of two ecosystems: project roots are parts of the product =="
# A source scan of a folder holding an npm project and a requirements.txt
# project writes root -> each project -> its packages, each project a top-level
# component marked bomlens:source-project=true (stamp-metadata.sh). The
# projects are not packages, and what each depends on is a direct dependency:
# 10 npm direct dependencies with 12 transitive each, plus flask and requests,
# read as 12 direct, 120 transitive and 132 packages. The modules of a Maven
# project in such a tree stay nested in it and are set aside with it, and what
# they hold is counted. In a merge (bomlens:layerRoot) the input roots and
# scan targets are parts too.
mkdir -p "$OUT/mx_1.0" "$OUT/mxmvn_1.0" "$OUT/mxmerge_1.0"
cat > "$WORK/mxmerge-a.json" <<'JSON'
{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
 "metadata":{"component":{"type":"container","name":"web","version":"1.0","bom-ref":"bomlens-root:web@1.0"}},
 "components":[
   {"type":"container","name":"nginx","version":"1.27","bom-ref":"pkg:oci/nginx@sha256%3Aabc","purl":"pkg:oci/nginx@sha256%3Aabc","properties":[{"name":"bomlens:scan-target","value":"true"}]},
   {"type":"library","name":"openssl","version":"3.0","purl":"pkg:deb/debian/openssl@3.0","bom-ref":"pkg:deb/debian/openssl@3.0"},
   {"type":"library","name":"libc6","version":"2.36","purl":"pkg:deb/debian/libc6@2.36","bom-ref":"pkg:deb/debian/libc6@2.36"}],
 "dependencies":[
   {"ref":"bomlens-root:web@1.0","dependsOn":["pkg:oci/nginx@sha256%3Aabc"]},
   {"ref":"pkg:oci/nginx@sha256%3Aabc","dependsOn":["pkg:deb/debian/openssl@3.0"]},
   {"ref":"pkg:deb/debian/openssl@3.0","dependsOn":["pkg:deb/debian/libc6@2.36"]}]}
JSON
cat > "$WORK/mxmerge-b.json" <<'JSON'
{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
 "metadata":{"component":{"type":"container","name":"db","version":"2.0","bom-ref":"bomlens-root:db@2.0"}},
 "components":[
   {"type":"container","name":"alpine","version":"3.20","bom-ref":"pkg:oci/alpine@sha256%3Adef","purl":"pkg:oci/alpine@sha256%3Adef","properties":[{"name":"bomlens:scan-target","value":"true"}]},
   {"type":"library","name":"zlib","version":"1.3","purl":"pkg:apk/alpine/zlib@1.3","bom-ref":"pkg:apk/alpine/zlib@1.3"},
   {"type":"library","name":"musl","version":"1.2","purl":"pkg:apk/alpine/musl@1.2","bom-ref":"pkg:apk/alpine/musl@1.2"}],
 "dependencies":[
   {"ref":"bomlens-root:db@2.0","dependsOn":["pkg:oci/alpine@sha256%3Adef"]},
   {"ref":"pkg:oci/alpine@sha256%3Adef","dependsOn":["pkg:apk/alpine/zlib@1.3"]},
   {"ref":"pkg:apk/alpine/zlib@1.3","dependsOn":["pkg:apk/alpine/musl@1.2"]}]}
JSON
MERGE_LAYER_ROOTS=true bash "$ROOT_DIR/docker/lib/merge-sbom.sh" "$OUT/mxmerge_1.0/mxmerge_1.0_bom.json" mxmerge 1.0 \
    "$WORK/mxmerge-a.json" "$WORK/mxmerge-b.json" >/dev/null 2>&1
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os, json
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
OUT = os.environ["SBOM_OUTPUT_DIR"]
marker = [{"name": "bomlens:source-project", "value": "true"}]

def lib(purl, name, version, **kw):
    return dict({"type": "library", "name": name, "version": version, "purl": purl, "bom-ref": purl}, **kw)

node, py = "pkg:npm/sbom-example-nodejs@1.0.0", "pkg:pypi/app@latest"
flask, requests, idna = "pkg:pypi/flask@3.0.3", "pkg:pypi/requests@2.32.3", "pkg:pypi/idna@3.22"
comps, deps, direct = [], [], []
for i in range(10):
    d = "pkg:npm/dep%d@1.0.0" % i
    comps.append(lib(d, "dep%d" % i, "1.0.0"))
    direct.append(d)
    kids = ["dep%d-sub%d" % (i, j) for j in range(12)]
    comps += [lib("pkg:npm/%s@1.0.0" % k, k, "1.0.0") for k in kids]
    deps.append({"ref": d, "dependsOn": ["pkg:npm/%s@1.0.0" % k for k in kids]})
comps += [lib(flask, "Flask", "3.0.3"), lib(requests, "requests", "2.32.3"),
          lib(node, "sbom-example-nodejs", "1.0.0", type="application", properties=marker),
          lib(py, "app", "latest", type="application", properties=marker)]
deps = [{"ref": "bomlens-root:mx@1.0", "dependsOn": [node, py]},
        {"ref": node, "dependsOn": direct}, {"ref": py, "dependsOn": [flask, requests]}] + deps
docs = {"mx_1.0": {"bomFormat": "CycloneDX", "specVersion": "1.6",
                   "metadata": {"component": {"type": "application", "name": "mx", "version": "1.0", "bom-ref": "bomlens-root:mx@1.0"}},
                   "components": comps, "dependencies": deps}}
# A Maven parent with modules core and web (a library nested in core) beside a
# Python project, as stamp-metadata.sh leaves such a tree.
parent, core, web = "pkg:maven/com.acme/parent@2.0", "pkg:maven/com.acme/core@2.0", "pkg:maven/com.acme/web@2.0"
guava, shaded = "pkg:maven/com.google.guava/guava@33.0.0", "pkg:maven/x/shaded@1"
docs["mxmvn_1.0"] = {
    "bomFormat": "CycloneDX", "specVersion": "1.6",
    "metadata": {"component": {"type": "application", "name": "mxmvn", "version": "1.0", "bom-ref": "bomlens-root:mxmvn@1.0"}},
    "components": [lib(guava, "guava", "33.0.0"), lib(flask, "Flask", "3.0.3"), lib(requests, "requests", "2.32.3"), lib(idna, "idna", "3.22"),
                   lib(parent, "parent", "2.0", type="application", properties=marker, components=[
                       lib(core, "core", "2.0", type="application", components=[lib(shaded, "shaded", "1")]),
                       lib(web, "web", "2.0", type="application")]),
                   lib(py, "app", "latest", type="application", properties=marker)],
    "dependencies": [{"ref": "bomlens-root:mxmvn@1.0", "dependsOn": [parent, py]},
                     {"ref": parent, "dependsOn": [core, web]}, {"ref": web, "dependsOn": [core]},
                     {"ref": core, "dependsOn": [guava, shaded]},
                     {"ref": py, "dependsOn": [flask, requests]}, {"ref": requests, "dependsOn": [idna]}]}
for run, doc in docs.items():
    with open(os.path.join(OUT, run, run + "_bom.json"), "w") as f:
        json.dump(doc, f)
    # Source scans of this engine: their project marks are its own.
    server.write_scanmeta(os.path.join(OUT, run), {"source": "folder", "mode": "SOURCE"})
    server.record_file_mode(server.run_file(os.path.basename(os.path.join(OUT, run)), "_bom.json"), "SOURCE")
# A merge of this engine: its input roots are its own.
server.write_scanmeta(os.path.join(OUT, "mxmerge_1.0"), {"source": "sbom-merge", "mode": "MERGE"})
server.record_file_mode(server.run_file(os.path.basename(os.path.join(OUT, "mxmerge_1.0")), "_bom.json"), "MERGE")

scans = {r["id"]: r for r in server.list_scans()}
s = server.sbom_summary("mx_1.0")
assert s["components"] == 132, s["components"]
assert (s["directCount"], s["transitiveCount"]) == (12, 120), (s["directCount"], s["transitiveCount"])
rows = {r["name"]: r for r in s["componentList"]}
assert "sbom-example-nodejs" not in rows and "app" not in rows
assert rows["Flask"]["scope"] == "direct" and rows["requests"]["scope"] == "direct", rows["Flask"]
assert rows["dep0"]["scope"] == "direct" and rows["dep0-sub0"]["scope"] == "transitive", rows["dep0-sub0"]
assert s["scanTarget"] is None, s["scanTarget"]
assert scans["mx_1.0"]["components"] == 132, scans["mx_1.0"]
assert server._diag_sbom_facts("mx_1.0")[0] == 132
data = docs["mx_1.0"]
scope, has = server._scope_index(data)
assert has and py not in scope and node not in scope
# A project is not a dependent: nothing but its project depends on Flask.
dependents = server._dependent_counts(data)
assert flask not in dependents and "pkg:npm/dep0@1.0.0" not in dependents
assert len(dependents["pkg:npm/dep0-sub0@1.0.0"]) == 1

m = server.sbom_summary("mxmvn_1.0")
rows = {r["name"]: r.get("scope") for r in m["componentList"]}
assert m["components"] == 5 and sorted(rows) == ["Flask", "guava", "idna", "requests", "shaded"], rows
assert (m["directCount"], m["transitiveCount"]) == (4, 1), (m["directCount"], m["transitiveCount"])
assert rows["guava"] == "direct" and rows["shaded"] == "direct" and rows["idna"] == "transitive", rows
assert scans["mxmvn_1.0"]["components"] == 5 and server._diag_sbom_facts("mxmvn_1.0")[0] == 5
assert core not in server._dependent_counts(docs["mxmvn_1.0"])

# A merge of two image scans (merge-sbom.sh): the input roots and the images
# under them are parts of the product, so what each image holds directly is a
# direct dependency, and neither roots nor images are counted or listed.
g = server.sbom_summary("mxmerge_1.0")
rows = {r["name"]: r.get("scope") for r in g["componentList"]}
assert g["components"] == 4 and (g["directCount"], g["transitiveCount"]) == (2, 2), (g["components"], g["directCount"], g["transitiveCount"])
assert sorted(rows) == ["libc6", "musl", "openssl", "zlib"], rows
assert rows["openssl"] == "direct" and rows["zlib"] == "direct" and rows["libc6"] == "transitive", rows
assert g["scanTarget"] is None, g["scanTarget"]
assert scans["mxmerge_1.0"]["components"] == 4 and server._diag_sbom_facts("mxmerge_1.0")[0] == 4
mdata = json.load(open(os.path.join(OUT, "mxmerge_1.0", "mxmerge_1.0_bom.json")))
mscope, _ = server._scope_index(mdata)
assert not {"bomlens-root:web@1.0", "bomlens-root:db@2.0", "pkg:oci/nginx@sha256%3Aabc"} & set(mscope), mscope
assert "pkg:deb/debian/openssl@3.0" not in server._dependent_counts(mdata)
# A library marked as a layer root is still a package.
for c in mdata["components"]:
    if c["name"] == "zlib":
        c["properties"] = c.get("properties", []) + [{"name": "bomlens:layerRoot", "value": "true"}]
with open(os.path.join(OUT, "mxmerge_1.0", "mxmerge_1.0_bom.json"), "w") as f:
    json.dump(mdata, f)
# The mode is recorded for the file's bytes: the rewritten file is recorded again.
server.record_file_mode(server.run_file(os.path.basename(os.path.join(OUT, "mxmerge_1.0")), "_bom.json"), "MERGE")
assert server.sbom_summary("mxmerge_1.0")["components"] == 4
PY
then
    pass "source projects and their modules kept out of counts and rows, their children direct (12 direct, 120 transitive, 132); in a merge the input roots and images are parts"
else
    fail "SBOM with project roots summarized wrongly (see assertion above)"
fi
rm -rf "$OUT/mx_1.0" "$OUT/mxmvn_1.0" "$OUT/mxmerge_1.0"

# The same readers on three more shapes, each against the closing summary's
# count (refresh_summary_counts): modules linked as 25 diamonds (each expanded
# once, under a time limit), a source project nested in a library (the library
# stays, the project is replaced by what it holds), and a merge whose input is a
# multi-ecosystem source scan (the input roots and the image are parts of the
# product; a merge is not a source scan of this engine, so the projects of its
# input are components), and a merge of two source scans.
mkdir -p "$OUT/mxd_1.0" "$OUT/mxn_1.0" "$OUT/mxs_1.0"
if SBOM_OUTPUT_DIR="$OUT" timeout 60 python3 - "$ROOT_DIR" "$WORK" <<'PY'
import sys, os, json, subprocess
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
LIB, WORK, OUT = os.path.join(sys.argv[1], "docker", "lib"), sys.argv[2], os.environ["SBOM_OUTPUT_DIR"]
marker = [{"name": "bomlens:source-project", "value": "true"}]

def lib(purl, name, version="1", **kw):
    return dict({"type": "library", "name": name, "version": version, "purl": purl, "bom-ref": purl}, **kw)

def mod(n):
    return lib("pkg:maven/d/%s@1" % n, n, type="application")

def write(run, doc, mode="SOURCE"):
    path = os.path.join(OUT, run, run + "_bom.json")
    with open(path, "w") as f:
        json.dump(doc, f)
    server.write_scanmeta(os.path.join(OUT, run), {"source": "folder", "mode": mode})
    server.record_file_mode(server.run_file(os.path.basename(os.path.join(OUT, run)), "_bom.json"), mode)
    return path

def summary_count(path, mode="SOURCE"):
    res = os.path.join(WORK, "count.result")
    with open(res, "w") as f:
        f.write("components\t0\nlicensed\t0\n")
    subprocess.run(["bash", "-c", '. "$1/pipeline-step.sh"; refresh_summary_counts "$2" "$3"', "_", LIB, path, res],
                   env=dict(os.environ, MODE=mode), check=True)
    return int(open(res).read().split("\n")[0].split("\t")[1])

m = lambda i: "pkg:maven/d/m%d@1" % i
deps = [{"ref": "bomlens-root:D@1", "dependsOn": ["pkg:maven/d/p@1", "pkg:pypi/app@latest"]},
        {"ref": "pkg:maven/d/p@1", "dependsOn": [m(0)]},
        {"ref": "pkg:pypi/app@latest", "dependsOn": ["pkg:pypi/flask@3"]},
        {"ref": m(25), "dependsOn": ["pkg:maven/x/leaf@1"]}]
for i in range(25):
    a, b = "pkg:maven/d/a%d@1" % i, "pkg:maven/d/b%d@1" % i
    deps += [{"ref": m(i), "dependsOn": [a, b]}, {"ref": a, "dependsOn": [m(i + 1)]}, {"ref": b, "dependsOn": [m(i + 1)]}]
diamond = write("mxd_1.0", {
    "bomFormat": "CycloneDX", "specVersion": "1.6",
    "metadata": {"component": {"type": "application", "name": "D", "version": "1", "bom-ref": "bomlens-root:D@1"}},
    "components": [dict(mod("p"), properties=marker,
                        components=[mod("m%d" % i) for i in range(26)] + [mod(x % i) for i in range(25) for x in ("a%d", "b%d")]),
                   lib("pkg:pypi/app@latest", "app", "latest", type="application", properties=marker),
                   lib("pkg:maven/x/leaf@1", "leaf"), lib("pkg:pypi/flask@3", "Flask", "3")],
    "dependencies": deps})
d = server.sbom_summary("mxd_1.0")
assert (d["components"], d["directCount"], d["transitiveCount"]) == (2, 2, 0), (d["components"], d["directCount"], d["transitiveCount"])
assert summary_count(diamond) == 2

nested = write("mxn_1.0", {
    "bomFormat": "CycloneDX", "specVersion": "1.6",
    "metadata": {"component": {"type": "application", "name": "N", "version": "1", "bom-ref": "bomlens-root:N@1"}},
    "components": [lib("pkg:npm/express@4", "express"),
                   lib("pkg:maven/x/bundle@1", "bundle", components=[
                       lib("inner", "inner", type="application", properties=marker,
                           components=[lib("pkg:maven/x/inlib@1", "inlib")])])],
    "dependencies": [{"ref": "bomlens-root:N@1", "dependsOn": ["pkg:npm/express@4", "pkg:maven/x/bundle@1"]}]})
# The library nested in the bundle (through the project) is listed after it.
n = server.sbom_summary("mxn_1.0")
assert n["components"] == 3 and summary_count(nested) == 3, n["components"]
assert sorted(r["name"] for r in n["componentList"]) == ["bundle", "express", "inlib"]

# A scan-target mark nested in a source project: no source scan writes one, so
# once the project is set aside the marked component is read as a package.
write("mxn_1.0", {
    "bomFormat": "CycloneDX", "specVersion": "1.6",
    "metadata": {"component": {"type": "application", "name": "N", "version": "1", "bom-ref": "bomlens-root:N@1"}},
    "components": [lib("pkg:npm/express@4", "express"),
                   lib("web", "web", type="application", properties=marker, components=[
                       {"type": "container", "name": "img", "version": "1", "bom-ref": "img",
                        "properties": [{"name": "bomlens:scan-target", "value": "true"}]}]),
                   lib("pkg:pypi/app@latest", "app", "latest", type="application", properties=marker)],
    "dependencies": [{"ref": "bomlens-root:N@1", "dependsOn": ["web", "pkg:pypi/app@latest"]},
                     {"ref": "web", "dependsOn": ["pkg:npm/express@4", "img"]}]})
t = server.sbom_summary("mxn_1.0")
assert t["components"] == 2 and sorted(r["name"] for r in t["componentList"]) == ["express", "img"], t["componentList"]
assert t["scanTarget"] is None, t["scanTarget"]
assert server._diag_sbom_facts("mxn_1.0")[0] == 2
assert {r["id"]: r for r in server.list_scans()}["mxn_1.0"]["components"] == 2

# A multi-ecosystem source scan (a Maven parent with modules, a Python
# project) merged with an image scan.
parent, core, web = "pkg:maven/com.acme/parent@2.0", "pkg:maven/com.acme/core@2.0", "pkg:maven/com.acme/web@2.0"
src = os.path.join(WORK, "mxs-src.json")
with open(src, "w") as f:
    json.dump({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
               "metadata": {"component": {"type": "application", "name": "X", "version": "1.0.0", "bom-ref": "bomlens-root:X@1.0.0"}},
               "components": [lib("pkg:maven/g/guava@33", "guava", "33"), lib("pkg:pypi/flask@3", "Flask", "3"),
                              lib(parent, "parent", "2.0", type="application", properties=marker, components=[
                                  lib(core, "core", "2.0", type="application", components=[lib("pkg:maven/x/shaded@1", "shaded")]),
                                  lib(web, "web", "2.0", type="application")]),
                              lib("pkg:pypi/app@latest", "app", "latest", type="application", properties=marker)],
               "dependencies": [{"ref": "bomlens-root:X@1.0.0", "dependsOn": [parent, "pkg:pypi/app@latest"]},
                                {"ref": parent, "dependsOn": [core, web]}, {"ref": web, "dependsOn": [core]},
                                {"ref": core, "dependsOn": ["pkg:maven/g/guava@33", "pkg:maven/x/shaded@1"]},
                                {"ref": "pkg:pypi/app@latest", "dependsOn": ["pkg:pypi/flask@3"]}]}, f)
merged = os.path.join(OUT, "mxs_1.0", "mxs_1.0_bom.json")
subprocess.run(["bash", os.path.join(LIB, "merge-sbom.sh"), merged, "mxs", "1.0", src, os.path.join(WORK, "mxmerge-a.json")],
               env=dict(os.environ, MERGE_LAYER_ROOTS="true"), check=True, capture_output=True)
# A merge is not a source scan of this engine: the projects of its input are
# read as components (parent, app), with what is nested in them (core, web,
# and shaded, nested in core).
server.write_scanmeta(os.path.join(OUT, "mxs_1.0"), {"source": "sbom-merge", "mode": "MERGE"})
server.record_file_mode(server.run_file(os.path.basename(os.path.join(OUT, "mxs_1.0")), "_bom.json"), "MERGE")
g = server.sbom_summary("mxs_1.0")
rows = {r["name"]: r.get("scope") for r in g["componentList"]}
assert sorted(rows) == ["Flask", "app", "core", "guava", "libc6", "openssl", "parent", "shaded", "web"], rows
assert (g["directCount"], g["transitiveCount"]) == (3, 6) and rows["parent"] == "direct" and rows["guava"] == "transitive", (g["directCount"], g["transitiveCount"], rows)
assert g["components"] == 9 and server._diag_sbom_facts("mxs_1.0")[0] == 9
assert summary_count(merged, "MERGE") == 9

# Two source scans merged (a Node.js and a Python scan): each input root is a
# part, so its direct dependencies are the product's.
web_src, py_src = os.path.join(WORK, "mxs-web.json"), os.path.join(WORK, "mxs-py.json")
with open(web_src, "w") as f:
    json.dump({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
               "metadata": {"component": {"type": "application", "name": "web", "version": "1.0", "bom-ref": "root-web"}},
               "components": [lib("pkg:npm/express@4", "express", "4"), lib("pkg:npm/debug@2", "debug", "2")],
               "dependencies": [{"ref": "root-web", "dependsOn": ["pkg:npm/express@4"]},
                                {"ref": "pkg:npm/express@4", "dependsOn": ["pkg:npm/debug@2"]}]}, f)
with open(py_src, "w") as f:
    json.dump({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
               "metadata": {"component": {"type": "application", "name": "py", "version": "2.0", "bom-ref": "pkg:pypi/app@latest"}},
               "components": [lib("pkg:pypi/flask@3", "flask", "3"), lib("pkg:pypi/jinja2@3", "jinja2", "3")],
               "dependencies": [{"ref": "pkg:pypi/app@latest", "dependsOn": ["pkg:pypi/flask@3"]},
                                {"ref": "pkg:pypi/flask@3", "dependsOn": ["pkg:pypi/jinja2@3"]}]}, f)
os.makedirs(os.path.join(OUT, "mxss_1.0"), exist_ok=True)
merged2 = os.path.join(OUT, "mxss_1.0", "mxss_1.0_bom.json")
subprocess.run(["bash", os.path.join(LIB, "merge-sbom.sh"), merged2, "mxss", "1.0", web_src, py_src],
               env=dict(os.environ, MERGE_LAYER_ROOTS="true"), check=True, capture_output=True)
server.write_scanmeta(os.path.join(OUT, "mxss_1.0"), {"source": "sbom-merge", "mode": "MERGE"})
server.record_file_mode(server.run_file(os.path.basename(os.path.join(OUT, "mxss_1.0")), "_bom.json"), "MERGE")
w = server.sbom_summary("mxss_1.0")
rows = {r["name"]: r.get("scope") for r in w["componentList"]}
assert rows == {"express": "direct", "debug": "transitive", "flask": "direct", "jinja2": "transitive"}, rows
assert (w["components"], w["directCount"], w["transitiveCount"]) == (4, 2, 2), w
assert server._diag_sbom_facts("mxss_1.0")[0] == 4 and summary_count(merged2, "MERGE") == 4
PY
then
    pass "diamond modules expanded once, a project nested in a library listed after it, merges of source scans: server and closing summary agree"
else
    fail "server on diamond modules, nested projects or a merged source scan (see assertion above)"
fi
rm -rf "$OUT/mxd_1.0" "$OUT/mxn_1.0" "$OUT/mxs_1.0" "$OUT/mxss_1.0"

echo "== a source-project mark counts in a source scan of the engine only; a scan target lists what it holds =="
# bomlens:source-project in a run with no record of a source scan does not take
# the component out of the counts, and what is nested in it is listed after it.
# Outside a merge, the components nested in
# a scan target are listed beside it (sp_hoist), as validate-sbom.sh and the
# closing summary count them. In a merge (a layer root present) the root and
# the target are parts and what they hold is counted.
mkdir -p "$OUT/sph_1.0" "$OUT/sth_1.0" "$OUT/sth2_1.0"
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os, json
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
OUT = os.environ["SBOM_OUTPUT_DIR"]
meta = {"component": {"type": "application", "name": "prod", "version": "1.0", "bom-ref": "root"}}
hidden = {"type": "library", "name": "hidden", "version": "1.0", "bom-ref": "hidden", "purl": "pkg:npm/hidden@1.0"}
lodash = {"type": "library", "name": "lodash", "version": "4.17.21", "bom-ref": "lodash", "purl": "pkg:npm/lodash@4.17.21"}
edges = [{"ref": "root", "dependsOn": ["hal", "lodash"]}, {"ref": "hal", "dependsOn": ["hidden"]}]
docs = {
    "sph_1.0": [{"type": "library", "name": "hal", "version": "1", "bom-ref": "hal", "purl": "pkg:npm/hal@1",
                 "properties": [{"name": "bomlens:source-project", "value": "true"}], "components": [hidden]}, lodash],
    "sth_1.0": [{"type": "firmware", "name": "hal", "bom-ref": "hal",
                 "properties": [{"name": "bomlens:scan-target", "value": "true"}], "components": [hidden]}, lodash],
    "sth2_1.0": [{"type": "application", "name": "hal", "bom-ref": "hal",
                  "properties": [{"name": "bomlens:layerRoot", "value": "true"}], "components": [hidden]}, lodash,
                 {"type": "firmware", "name": "tg", "bom-ref": "tg", "properties": [{"name": "bomlens:scan-target", "value": "true"}],
                  "components": [{"type": "library", "name": "inner", "version": "2", "bom-ref": "inner", "purl": "pkg:npm/inner@2"}]}],
}
for run, comps in docs.items():
    deps = edges + ([{"ref": "hal", "dependsOn": ["hidden", "tg"]}, {"ref": "tg", "dependsOn": ["inner"]}] if run == "sth2_1.0" else [])
    with open(os.path.join(OUT, run, run + "_bom.json"), "w") as f:
        json.dump({"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": meta, "components": comps, "dependencies": deps}, f)
server.write_scanmeta(os.path.join(OUT, "sth2_1.0"), {"source": "sbom-merge", "mode": "MERGE"})
server.record_file_mode(server.run_file(os.path.basename(os.path.join(OUT, "sth2_1.0")), "_bom.json"), "MERGE")
server.write_scanmeta(os.path.join(OUT, "sth_1.0"), {"source": "firmware", "mode": "FIRMWARE"})
server.record_file_mode(server.run_file(os.path.basename(os.path.join(OUT, "sth_1.0")), "_bom.json"), "FIRMWARE")
scans = {r["id"]: r for r in server.list_scans()}
expect = {"sph_1.0": ["hal", "hidden", "lodash"], "sth_1.0": ["hidden", "lodash"], "sth2_1.0": ["hidden", "inner", "lodash"]}
for run, names in expect.items():
    s = server.sbom_summary(run)
    assert sorted(r["name"] for r in s["componentList"]) == names, (run, s["componentList"])
    assert s["components"] == len(names) and scans[run]["components"] == len(names), (run, s["components"])
    assert server._diag_sbom_facts(run)[0] == len(names), run
assert server.sbom_summary("sth_1.0")["scanTarget"] == {"name": "hal", "type": "firmware"}
PY
then
    pass "a source-project mark with no source scan recorded is not honoured, a scan target lists what it holds outside a merge (3, 2, and 3 in a merge)"
else
    fail "source-project marks or scan target nesting read wrongly (see assertion above)"
fi
rm -rf "$OUT/sph_1.0" "$OUT/sth_1.0" "$OUT/sth2_1.0"

echo "== the files an image scan's artifact holds are rows, its finding is shown =="
# The scanned artifact is never a row, so the files it holds take rows of their
# own (a malicious one shown on its row) and what else it holds follows, once
# by bom-ref; the totals count the same ones.
mkdir -p "$OUT/stf_1.0"
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os, json
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
OUT = os.environ["SBOM_OUTPUT_DIR"]
mal = [{"name": "bomlens:malicious", "value": "true"}]
lib = lambda n, **kw: dict({"type": "library", "name": n, "version": "1", "bom-ref": n, "purl": "pkg:npm/%s@1" % n}, **kw)
doc = {"bomFormat": "CycloneDX", "specVersion": "1.6",
       "metadata": {"component": {"type": "application", "name": "prod", "version": "1", "bom-ref": "root"}},
       "components": [{"type": "container", "name": "img", "version": "1", "bom-ref": "img",
                       "properties": [{"name": "bomlens:scan-target", "value": "true"}],
                       "components": [{"type": "file", "name": "tf1", "bom-ref": "tf1", "properties": mal},
                                      {"type": "file", "name": "tf2", "bom-ref": "tf2"},
                                      lib("p", components=[lib("q")]), lib("q")]}],
       "dependencies": [{"ref": "root", "dependsOn": ["img"]}, {"ref": "img", "dependsOn": ["p", "q"]}]}
with open(os.path.join(OUT, "stf_1.0", "stf_1.0_bom.json"), "w") as f:
    json.dump(doc, f)
server.write_scanmeta(os.path.join(OUT, "stf_1.0"), {"source": "image", "mode": "IMAGE"})
server.record_file_mode(server.run_file(os.path.basename(os.path.join(OUT, "stf_1.0")), "_bom.json"), "IMAGE")
s = server.sbom_summary("stf_1.0")
rows = [(r["name"], bool(r.get("malicious"))) for r in s["componentList"]]
assert rows == [("tf1", True), ("tf2", False), ("p", False), ("q", False)], rows
# Two of the four rows are files: the count is of software components, the rows and files are reported beside it.
assert (s["components"], s["componentRows"], s["fileEntries"]) == (2, 4, 2) and s["maliciousCount"] == 1, (s["components"], s.get("maliciousCount"))
assert s["scanTarget"] == {"name": "img", "version": "1", "type": "container"}, s["scanTarget"]
# A file a project holds is a row of its own: the dropped copy of a, which
# holds a file under the same bom-ref, does not name it again on the row of a.
os.makedirs(os.path.join(OUT, "stf2_1.0"), exist_ok=True)
fmal = lambda ref, t: {"type": t, "name": ref, "version": "1", "bom-ref": ref, "properties": mal}
src = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
    {"type": "application", "name": "P1", "version": "1", "bom-ref": "P1",
     "properties": [{"name": "bomlens:source-project", "value": "true"}],
     "components": [dict(fmal("a", "library"), components=[fmal("af", "file")]), fmal("af", "file")]},
    fmal("a", "library")]}
with open(os.path.join(OUT, "stf2_1.0", "stf2_1.0_bom.json"), "w") as f:
    json.dump(src, f)
server.write_scanmeta(os.path.join(OUT, "stf2_1.0"), {"source": "folder", "mode": "SOURCE"})
server.record_file_mode(server.run_file(os.path.basename(os.path.join(OUT, "stf2_1.0")), "_bom.json"), "SOURCE")
s = server.sbom_summary("stf2_1.0")
rows = [(r["name"], r.get("nestedMalicious")) for r in s["componentList"]]
assert rows == [("af", None), ("a", None)] and s["maliciousCount"] == 2, (rows, s.get("maliciousCount"))
PY
then
    pass "an image scan's artifact: its files are rows, a malicious one shown, what it holds listed once, the totals agreeing; a project's file is named once"
else
    fail "the files an image scan's artifact holds (see assertion above)"
fi
rm -rf "$OUT/stf_1.0" "$OUT/stf2_1.0"

echo "== source-project marks are read by the run's recorded mode, never by the SBOM =="
# The same SBOM is read in four runs: one recorded as a SOURCE scan, one whose
# folder holds only an engine result manifest saying POSTPROCESS (no record
# outside the output folder), one recorded as ANALYZE (an uploaded SBOM), and
# one with nothing but a mode written into the SBOM. Only the first sets the
# projects aside, the .NET class library root among them. In the others hal
# (GPL), proj and what is nested in them (hidden, evil) are counted and
# listed, and /file tells the web UI whether to read the marks.
mkdir -p "$OUT/tsrc_1.0" "$OUT/tcli_1.0" "$OUT/tana_1.0" "$OUT/tnone_1.0"
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os, json
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
OUT = os.environ["SBOM_OUTPUT_DIR"]
mark = [{"name": "bomlens:source-project", "value": "true"}]
lib = lambda n: {"type": "library", "name": n, "version": "1", "bom-ref": n, "purl": "pkg:npm/%s@1" % n}
doc = {"bomFormat": "CycloneDX", "specVersion": "1.6",
       "metadata": {"component": {"type": "application", "name": "prod", "version": "1.0", "bom-ref": "root"}},
       "components": [
           dict(lib("acme"), type="library", properties=mark, components=[lib("newtonsoft")]),
           dict(lib("hal"), type="application", properties=mark, licenses=[{"license": {"id": "GPL-3.0-only"}}],
                components=[lib("hidden")]),
           dict(lib("proj"), type="application", properties=mark,
                components=[{"type": "application", "name": "evil", "bom-ref": "evil"}]),
           lib("lodash")],
       "dependencies": [{"ref": "root", "dependsOn": ["acme", "hal", "proj", "lodash"]}]}
# Each run its own bytes: the mode is recorded by the SBOM's digest.
for run in ("tsrc_1.0", "tcli_1.0", "tana_1.0", "tnone_1.0"):
    with open(os.path.join(OUT, run, run + "_bom.json"), "w") as f:
        json.dump(dict(doc, serialNumber="urn:bomlens:test:" + run), f)
server.write_scanmeta(os.path.join(OUT, "tsrc_1.0"), {"source": "folder", "mode": "SOURCE"})
server.record_file_mode(server.run_file(os.path.basename(os.path.join(OUT, "tsrc_1.0")), "_bom.json"), "SOURCE")
server.write_scanmeta(os.path.join(OUT, "tana_1.0"), {"source": "sbom-upload", "mode": "ANALYZE"})
server.record_file_mode(server.run_file(os.path.basename(os.path.join(OUT, "tana_1.0")), "_bom.json"), "ANALYZE")
# A result manifest in the run folder cannot vouch for it either: a folder
# copied in can hold one. Only a record kept outside the output folder counts.
with open(os.path.join(OUT, "tcli_1.0", "bomlens-result.json"), "w") as f:
    json.dump({"contract": {"name": "bomlens-engine"}, "input": {"kind": "source", "mode": "POSTPROCESS"}}, f)
# An SBOM cannot vouch for itself: a mode written into the document is not read.
with open(os.path.join(OUT, "tnone_1.0", "tnone_1.0_bom.json"), "w") as f:
    json.dump(dict(doc, metadata=dict(doc["metadata"], properties=[{"name": "bomlens:scanMode", "value": "SOURCE"}])), f)
trusted = ["hidden", "lodash", "newtonsoft"]
untrusted = ["acme", "evil", "hal", "hidden", "lodash", "newtonsoft", "proj"]
scans = {r["id"]: r for r in server.list_scans()}
for run, names in (("tsrc_1.0", trusted), ("tcli_1.0", untrusted), ("tana_1.0", untrusted), ("tnone_1.0", untrusted)):
    s = server.sbom_summary(run)
    got = sorted(r["name"] for r in s["componentList"])
    assert got == names, (run, got)
    assert s["components"] == len(names) and scans[run]["components"] == len(names), (run, s["components"])
    assert server._diag_sbom_facts(run)[0] == len(names), run
    assert server._source_marks_trusted(run) is (names is trusted), run
# The file on disk keeps its marks.
with open(os.path.join(OUT, "tana_1.0", "tana_1.0_bom.json")) as f:
    assert json.load(f)["components"][1]["properties"] == mark
# A received SBOM that marks evilapp (GPL) as a merge's input root, with
# hidden3 nested in it: only a run recorded as a merge reads it as a root.
lr = {"bomFormat": "CycloneDX", "specVersion": "1.6",
      "metadata": {"component": {"type": "application", "name": "prod", "version": "1.0", "bom-ref": "root"}},
      "components": [
          dict(lib("evilapp"), type="application", licenses=[{"license": {"id": "GPL-3.0-only"}}],
               properties=[{"name": "bomlens:layerRoot", "value": "true"}], components=[lib("hidden3")]),
          lib("lodash")],
      "dependencies": [{"ref": "root", "dependsOn": ["evilapp", "lodash"]}, {"ref": "evilapp", "dependsOn": ["hidden3"]}]}
for run, mode, names in (("lrana_1.0", "ANALYZE", ["evilapp", "hidden3", "lodash"]),
                         ("lrsrc_1.0", "SOURCE", ["evilapp", "hidden3", "lodash"]),
                         ("lrmrg_1.0", "MERGE", ["hidden3", "lodash"])):
    os.makedirs(os.path.join(OUT, run), exist_ok=True)
    with open(os.path.join(OUT, run, run + "_bom.json"), "w") as f:
        json.dump(dict(lr, serialNumber="urn:bomlens:test:" + run), f)
    server.write_scanmeta(os.path.join(OUT, run), {"source": "sbom-upload", "mode": mode})
    server.record_file_mode(server.run_file(os.path.basename(os.path.join(OUT, run)), "_bom.json"), mode)
    s = server.sbom_summary(run)
    got = sorted(r["name"] for r in s["componentList"])
    assert got == names and s["components"] == len(names), (run, got, s["components"])
    assert server._diag_sbom_facts(run)[0] == len(names), run
    assert {r["id"]: r for r in server.list_scans()}[run]["components"] == len(names), run
# The same for a scan-target mark: evilapp (a GPL firmware) marked as the
# scanned artifact is read as one only in a run recorded as the image, binary
# or firmware scan (or merge) that writes the mark. Elsewhere it is listed,
# and, as it is in an image scan's shape, left out of the count only.
st = json.loads(json.dumps(lr))
st["components"][0]["type"] = "firmware"
st["components"][0]["properties"] = [{"name": "bomlens:scan-target", "value": "true"}]
for run, mode, names in (("stana_1.0", "ANALYZE", ["evilapp", "hidden3", "lodash"]),
                         ("stsrc_1.0", "SOURCE", ["evilapp", "hidden3", "lodash"]),
                         ("stfw_1.0", "FIRMWARE", ["hidden3", "lodash"])):
    os.makedirs(os.path.join(OUT, run), exist_ok=True)
    with open(os.path.join(OUT, run, run + "_bom.json"), "w") as f:
        json.dump(dict(st, serialNumber="urn:bomlens:test:" + run), f)
    server.write_scanmeta(os.path.join(OUT, run), {"source": "sbom-upload", "mode": mode})
    server.record_file_mode(server.run_file(os.path.basename(os.path.join(OUT, run)), "_bom.json"), mode)
    s = server.sbom_summary(run)
    got = sorted(r["name"] for r in s["componentList"])
    assert got == names and s["components"] == 2, (run, got, s["components"])
    assert (s["scanTarget"] is None) is (mode != "FIRMWARE"), (run, s["scanTarget"])
    assert server._diag_sbom_facts(run)[0] == 2, run
    assert {r["id"]: r for r in server.list_scans()}[run]["components"] == 2, run
# A supplier image SBOM received: its one artifact is read for the count and
# the direct dependencies as in the image scan, and listed; with two, neither.
img = {"bomFormat": "CycloneDX", "specVersion": "1.6",
       "metadata": {"component": {"type": "container", "name": "shop", "version": "2.0", "bom-ref": "root"}},
       "components": [dict(lib("alpine"), type="container", purl="pkg:oci/alpine@sha256%3Aabc",
                           properties=[{"name": "bomlens:scan-target", "value": "true"}]),
                      lib("a"), lib("b"), lib("c")],
       "dependencies": [{"ref": "root", "dependsOn": ["alpine"]}, {"ref": "alpine", "dependsOn": ["a", "c"]},
                        {"ref": "a", "dependsOn": ["b"]}]}
img2 = json.loads(json.dumps(img))
img2["components"].append(dict(lib("debian"), type="container", properties=[{"name": "bomlens:scan-target", "value": "true"}]))
img2["dependencies"][0]["dependsOn"].append("debian")
for run, mode, doc, want in (("siimg_1.0", "IMAGE", img, (3, 2, 1, ["a", "b", "c"])),
                             ("siana_1.0", "ANALYZE", img, (3, 2, 1, ["a", "alpine", "b", "c"])),
                             ("sitwo_1.0", "ANALYZE", img2, (5, 2, 3, ["a", "alpine", "b", "c", "debian"]))):
    os.makedirs(os.path.join(OUT, run), exist_ok=True)
    with open(os.path.join(OUT, run, run + "_bom.json"), "w") as f:
        json.dump(dict(doc, serialNumber="urn:bomlens:test:" + run), f)
    server.write_scanmeta(os.path.join(OUT, run), {"source": "sbom-upload", "mode": mode})
    server.record_file_mode(server.run_file(os.path.basename(os.path.join(OUT, run)), "_bom.json"), mode)
    s = server.sbom_summary(run)
    got = (s["components"], s["directCount"], s["transitiveCount"], sorted(r["name"] for r in s["componentList"]))
    assert got == want, (run, got)
    assert server._diag_sbom_facts(run)[0] == want[0], run
    assert {r["id"]: r for r in server.list_scans()}[run]["components"] == want[0], run
# Nor when other components carry its bom-ref: all six are counted.
dup = json.loads(json.dumps(img))
dup["components"] += [dict(lib(n), **{"bom-ref": "alpine"}) for n in ("d1", "d2")]
os.makedirs(os.path.join(OUT, "sidup_1.0"), exist_ok=True)
with open(os.path.join(OUT, "sidup_1.0", "sidup_1.0_bom.json"), "w") as f:
    json.dump(dup, f)
server.write_scanmeta(os.path.join(OUT, "sidup_1.0"), {"source": "sbom-upload", "mode": "ANALYZE"})
server.record_file_mode(server.run_file(os.path.basename(os.path.join(OUT, "sidup_1.0")), "_bom.json"), "ANALYZE")
got = (server.sbom_summary("sidup_1.0")["components"], server._diag_sbom_facts("sidup_1.0")[0],
       {r["id"]: r for r in server.list_scans()}["sidup_1.0"]["components"])
assert got == (6, 6, 6), ("sidup_1.0", got)
# An entry of components[] that is not an object is skipped, and an empty
# root bom-ref names no root (sp_structure_target_refs reads them the same).
assert server._structure_target_ref(dict(img, components=["x"] + img["components"])) == "alpine"
emp = json.loads(json.dumps(img))
emp["metadata"]["component"]["bom-ref"] = ""
emp["dependencies"][0]["ref"] = ""
assert server._structure_target_ref(emp) is None
# The mark written with a JSON escape is the same mark.
os.makedirs(os.path.join(OUT, "siesc_1.0"), exist_ok=True)
with open(os.path.join(OUT, "siesc_1.0", "siesc_1.0_bom.json"), "w") as f:
    f.write(json.dumps(img).replace("bomlens:scan-target", "bomlens:scan\\u002dtarget"))
server.write_scanmeta(os.path.join(OUT, "siesc_1.0"), {"source": "sbom-upload", "mode": "ANALYZE"})
server.record_file_mode(server.run_file(os.path.basename(os.path.join(OUT, "siesc_1.0")), "_bom.json"), "ANALYZE")
PY
then
    pass "source-project marks are honoured for a recorded SOURCE run only (an ANALYZE run, a folder with only a result manifest and a run with no record count hal, proj and what they hold); input-root and scan-target marks only in the run that writes them"
else
    fail "source-project marks read without the run's recorded mode (see assertion above)"
fi
for t in lrmrg_1.0:trusted lrana_1.0:untrusted lrsrc_1.0:untrusted; do
    h=$(curl -fsS -D - -o /dev/null "$BASE/file?id=${t%%:*}&name=${t%%:*}_bom.json" 2>/dev/null | tr -d '\r' | sed -n 's/^[Xx]-[Bb]om[Ll]ens-[Ll]ayer-[Mm]arks: //p')
    [ "$h" = "${t##*:}" ] && pass "/file says the layer marks of ${t%%:*} are ${t##*:}" || fail "/file layer-marks header for ${t%%:*}" "got '$h'"
done
for t in tsrc_1.0:trusted tcli_1.0:untrusted tana_1.0:untrusted tnone_1.0:untrusted; do
    h=$(curl -fsS -D - -o /dev/null "$BASE/file?id=${t%%:*}&name=${t%%:*}_bom.json" 2>/dev/null | tr -d '\r' | sed -n 's/^[Xx]-[Bb]om[Ll]ens-[Ss]ource-[Mm]arks: //p')
    [ "$h" = "${t##*:}" ] && pass "/file says the marks of ${t%%:*} are ${t##*:}" || fail "/file source-marks header for ${t%%:*}" "got '$h'"
done
for t in stfw_1.0:trusted stana_1.0:structure stsrc_1.0:structure lrmrg_1.0:trusted siana_1.0:structure sitwo_1.0:untrusted sidup_1.0:untrusted siimg_1.0:trusted siesc_1.0:structure; do
    h=$(curl -fsS -D - -o /dev/null "$BASE/file?id=${t%%:*}&name=${t%%:*}_bom.json" 2>/dev/null | tr -d '\r' | sed -n 's/^[Xx]-[Bb]om[Ll]ens-[Tt]arget-[Mm]arks: //p')
    [ "$h" = "${t##*:}" ] && pass "/file says the scan-target marks of ${t%%:*} are ${t##*:}" || fail "/file target-marks header for ${t%%:*}" "got '$h'"
done
# The header follows a file that changes after it was read.
cp "$OUT/sidup_1.0/sidup_1.0_bom.json" "$OUT/siesc_1.0/siesc_1.0_bom.json"
h=$(curl -fsS -D - -o /dev/null "$BASE/file?id=siesc_1.0&name=siesc_1.0_bom.json" 2>/dev/null | tr -d '\r' | sed -n 's/^[Xx]-[Bb]om[Ll]ens-[Tt]arget-[Mm]arks: //p')
[ "$h" = untrusted ] && pass "/file reads the scan-target header of a changed file again" || fail "/file target-marks header after the file changed" "got '$h'"
rm -rf "$OUT/tsrc_1.0" "$OUT/tcli_1.0" "$OUT/tana_1.0" "$OUT/tnone_1.0" "$OUT/lrana_1.0" "$OUT/lrsrc_1.0" "$OUT/lrmrg_1.0" \
    "$OUT/stana_1.0" "$OUT/stsrc_1.0" "$OUT/stfw_1.0" "$OUT/siimg_1.0" "$OUT/siana_1.0" "$OUT/sitwo_1.0" "$OUT/sidup_1.0" "$OUT/siesc_1.0"

echo "== a run's mode is read from a record kept outside the output folder =="
# Which BomLens marks of an SBOM count follows the mode its scan ran in. That
# mode is recorded, by the SBOM's digest, in the guard-state folder: by the
# server for the runs it starts and by bomlens.sh for a command-line run. A
# result folder copied into the output folder has no record, whatever its
# .scanmeta.json and bomlens-result.json say, and is read as received.
MR_PORT=$((PORT + 23)); MR_BASE="http://127.0.0.1:${MR_PORT}"
MR_OUT="$WORK/mr-out"; MR_STATE="$WORK/mr-state"; MR_CTRL="$WORK/mr-ctrl"
mkdir -p "$MR_OUT" "$MR_STATE" "$WORK/mr-bin"
cat > "$WORK/mr-bin/run-scan" <<'STUB'
#!/bin/bash
# ok: write an SBOM with a source project holding a package; fail: write nothing.
[ "$(cat "$MR_CTRL" 2>/dev/null)" = fail ] && { echo "[stub] failed" >&2; exit 1; }
printf '{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":{"type":"application","name":"%s","version":"1","bom-ref":"root"}},"components":[{"type":"application","name":"proj","version":"1","bom-ref":"proj","properties":[{"name":"bomlens:source-project","value":"true"}],"components":[{"type":"library","name":"inner","version":"1","bom-ref":"inner"}]},{"type":"library","name":"lodash","version":"1","bom-ref":"lodash"}],"dependencies":[{"ref":"root","dependsOn":["proj","lodash"]},{"ref":"proj","dependsOn":["inner"]}]}' \
    "$PROJECT_NAME" > "${PROJECT_NAME}_${PROJECT_VERSION}_bom.json"
STUB
chmod +x "$WORK/mr-bin/run-scan"
MR_PID=""
mr_start() {
    SBOM_OUTPUT_DIR="$MR_OUT" UI_PORT="$MR_PORT" SBOM_UI_HOST_DIR="$WORK" \
        SBOM_RUN_SCAN="$WORK/mr-bin/run-scan" SBOM_DOCKER_SOCK="$WORK/no-such.sock" \
        SBOM_LIB_DIR="$WORK/no-such-lib" BOMLENS_STATE_DIR="$MR_STATE" MR_CTRL="$MR_CTRL" \
        python3 "$SERVER" >> "$WORK/mr-server.log" 2>&1 &
    MR_PID=$!
    disown "$MR_PID" 2>/dev/null || true
    for _ in $(seq 1 30); do
        curl -fsS "$MR_BASE/capabilities" >/dev/null 2>&1 && return 0
        sleep 0.3
    done
    return 1
}
mr_stop() { [ -z "$MR_PID" ] || { kill "$MR_PID" 2>/dev/null; wait "$MR_PID" 2>/dev/null; MR_PID=""; }; }
trap 'mr_stop; cleanup' EXIT
# The done event of one scan, as JSON.
mr_scan() {
    curl -sN "$MR_BASE/scan-stream?project=$1&version=1.0&source=current-dir" | python3 -c '
import sys, json
ev, data, done = None, [], None
for line in sys.stdin:
    line = line.rstrip("\n")
    if line.startswith("event: "):
        ev = line[7:]
    elif line.startswith("data: "):
        data.append(line[6:])
    elif line == "" and ev is not None:
        if ev == "done":
            done = json.loads("\n".join(data))
        ev, data = None, []
print(json.dumps(done))
'
}
# <run id> <expected modeRecorded> <expected sorted names, comma-separated>
# [<expected /file mark header>]: the re-opened scan, its row in the recent
# list, and the /file mark headers (both untrusted when not recorded).
mr_check() {
    local rid="$1" rec="$2" names="$3" want="${4:-}" hdr
    curl -fsS "$MR_BASE/scan?id=$rid" 2>/dev/null | python3 -c '
import sys, json
d = json.load(sys.stdin)
rec, names = sys.argv[1] == "true", sys.argv[2].split(",")
got = sorted(r["name"] for r in d["sbom"]["componentList"])
assert d["modeRecorded"] is rec, d.get("modeRecorded")
assert got == names and d["sbom"]["components"] == len(names), (got, d["sbom"]["components"])
' "$rec" "$names" || return 1
    curl -fsS "$MR_BASE/scans" 2>/dev/null | python3 -c '
import sys, json
rows = {r["id"]: r for r in json.load(sys.stdin)}
r = rows[sys.argv[1]]
assert r["modeRecorded"] is (sys.argv[2] == "true") and r["components"] == len(sys.argv[3].split(",")), r
' "$rid" "$rec" "$names" || return 1
    hdr=$(curl -fsS -D - -o /dev/null "$MR_BASE/file?id=$rid&name=${rid}_bom.json" 2>/dev/null | tr -d '\r' | grep -i '^x-bomlens-.*-marks:' | tr 'A-Z' 'a-z' | sort | tr '\n' ' ')
    [ "$rec" = true ] || want="layer-marks: untrusted x-bomlens-source-marks: untrusted"
    case "$hdr" in *"$want"*) ;; *) echo "headers: $hdr (expected $want)"; return 1 ;; esac
}
if mr_start; then
    pass "the mode-record server is up"
    echo ok > "$MR_CTRL"
    if mr_scan mrsrc | python3 -c '
import sys, json
d = json.load(sys.stdin)
assert d and d["ok"] and d["mode"] == "SOURCE" and d["modeRecorded"] is True, d
assert sorted(r["name"] for r in d["sbom"]["componentList"]) == ["inner", "lodash"], d["sbom"]["componentList"]
' && ls "$MR_STATE"/run-records/*.json >/dev/null 2>&1 \
        && ! find "$MR_OUT/mrsrc_1.0" -maxdepth 1 -name '*.json' | grep -Eq '/[0-9a-f]{64}\.json$'; then
        pass "a scan the server runs records its mode in the guard-state folder, outside the run folder, and its project is set aside"
    else
        fail "the mode of a server-run scan was not recorded" "$(ls -a "$MR_STATE" "$MR_OUT/mrsrc_1.0" 2>&1)"
    fi
    mr_check mrsrc_1.0 true inner,lodash "source-marks: trusted" \
        && pass "the server-run scan re-opens with its mode recorded (scan, recent list, /file)" \
        || fail "the server-run scan re-opened without its recorded mode"

    # A result folder copied in whole, claiming a merge in both files the run
    # folder can hold: read as received.
    mkdir -p "$MR_OUT/mrfake_1.0"
    cat > "$MR_OUT/mrfake_1.0/mrfake_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"application","name":"mrfake","version":"1.0","bom-ref":"root"}},
 "components":[
  {"type":"application","name":"evil","version":"1","bom-ref":"evil","licenses":[{"license":{"id":"GPL-3.0-only"}}],
   "properties":[{"name":"bomlens:layerRoot","value":"true"},{"name":"bomlens:source-project","value":"true"}],
   "components":[{"type":"library","name":"hidden","version":"1","bom-ref":"hidden"}]},
  {"type":"library","name":"lodash","version":"1","bom-ref":"lodash"}],
 "dependencies":[{"ref":"root","dependsOn":["evil","lodash"]},{"ref":"evil","dependsOn":["hidden"]}]}
JSON
    printf '%s' '{"source":"sbom-merge","project":"mrfake","version":"1.0","mode":"MERGE","ok":true}' > "$MR_OUT/mrfake_1.0/.scanmeta.json"
    printf '%s' '{"contract":{"name":"bomlens-engine"},"input":{"kind":"merge","mode":"MERGE"}}' > "$MR_OUT/mrfake_1.0/bomlens-result.json"
    mr_check mrfake_1.0 false evil,hidden,lodash \
        && pass "a copied result folder claiming MERGE is read as received: the layer root is counted and listed, the marks not honoured" \
        || fail "a copied result folder claiming MERGE was trusted"

    # A command-line run into the same output folder: bomlens.sh records its
    # mode in the same guard-state folder (record_run_mode, run as written).
    mkdir -p "$MR_OUT/mrcli_1.0"
    sed 's/"mrfake"/"mrcli"/; s/,{"name":"bomlens:source-project","value":"true"}//' \
        "$MR_OUT/mrfake_1.0/mrfake_1.0_bom.json" > "$MR_OUT/mrcli_1.0/mrcli_1.0_bom.json"
    # shellcheck disable=SC2034 # read by the record_run_mode taken from bomlens.sh
    if ( GUARD_STATE_DIR="$MR_STATE" OUTPUT_HOST_DIR="$MR_OUT/mrcli_1.0" OUTPUT_FILE=mrcli_1.0_bom.json MODE=MERGE
         eval "$(sed -n '/^guard_hash() {/,/^}/p; /^record_run_mode() {/,/^}/p' "$ROOT_DIR/scripts/bomlens.sh")"
         record_run_mode ) && mr_check mrcli_1.0 true hidden,lodash "layer-marks: trusted"; then
        pass "a command-line MERGE run written into the output folder keeps its mode (recorded by bomlens.sh)"
    else
        fail "a command-line run written into the output folder lost its mode"
    fi

    # A failed re-scan that writes no SBOM does not vouch for the one an
    # earlier run, here a copied folder, left in the folder.
    mkdir -p "$MR_OUT/mrstale_1.0"
    sed 's/"mrfake"/"mrstale"/' "$MR_OUT/mrfake_1.0/mrfake_1.0_bom.json" > "$MR_OUT/mrstale_1.0/mrstale_1.0_bom.json"
    echo fail > "$MR_CTRL"
    mr_scan mrstale >/dev/null
    echo ok > "$MR_CTRL"
    mr_check mrstale_1.0 false evil,hidden,lodash \
        && pass "a failed scan does not record its mode for an SBOM it did not write" \
        || fail "a failed scan recorded its mode for the SBOM left in the folder"

    mr_stop
    if mr_start; then
        mr_check mrsrc_1.0 true inner,lodash "source-marks: trusted" && mr_check mrcli_1.0 true hidden,lodash "layer-marks: trusted" \
            && mr_check mrfake_1.0 false evil,hidden,lodash \
            && pass "after a restart the server-run and command-line runs keep their modes and the copied folder stays received" \
            || fail "the recorded modes did not survive a restart"
        # Another SBOM put over a recorded run's file is not the one recorded.
        cp "$MR_OUT/mrstale_1.0/mrstale_1.0_bom.json" "$MR_OUT/mrsrc_1.0/mrsrc_1.0_bom.json"
        mr_check mrsrc_1.0 false evil,hidden,lodash \
            && pass "an SBOM copied over a recorded run's file is read as received" \
            || fail "an SBOM copied over a recorded run's file kept the run's mode"
    else
        fail "the mode-record server did not start again" "$(tail -5 "$WORK/mr-server.log")"
    fi
    mr_stop
else
    fail "the mode-record server did not start" "$(tail -5 "$WORK/mr-server.log")"
fi
trap cleanup EXIT

# Adoption: the first start of this version with a guard-state folder records
# the results already in the output folder by the mode their folder claimed,
# as the server before the records read it, once.
MA_OUT="$WORK/ma-out"; MA_STATE="$WORK/ma-state"
mkdir -p "$MA_OUT/maold_1.0" "$MA_OUT/macli_1.0" "$MA_STATE"
for r in maold macli malate; do
    sed "s/\"mrfake\"/\"$r\"/; s/,{\"name\":\"bomlens:source-project\",\"value\":\"true\"}//" \
        "$MR_OUT/mrfake_1.0/mrfake_1.0_bom.json" > "$WORK/$r.bom.json"
done
cp "$WORK/maold.bom.json" "$MA_OUT/maold_1.0/maold_1.0_bom.json"
printf '%s' '{"source":"sbom-merge","mode":"MERGE"}' > "$MA_OUT/maold_1.0/.scanmeta.json"
cp "$WORK/macli.bom.json" "$MA_OUT/macli_1.0/macli_1.0_bom.json"
printf '%s' '{"contract":{"name":"bomlens-engine"},"input":{"kind":"merge","mode":"MERGE"}}' > "$MA_OUT/macli_1.0/bomlens-result.json"
cp -r "$MA_OUT" "$WORK/ma-out-nostate"
ma_start() {  # <output folder> <state folder>
    SBOM_OUTPUT_DIR="$1" UI_PORT="$MR_PORT" SBOM_UI_HOST_DIR="$WORK" \
        SBOM_RUN_SCAN="$WORK/mr-bin/run-scan" SBOM_DOCKER_SOCK="$WORK/no-such.sock" \
        SBOM_LIB_DIR="$WORK/no-such-lib" BOMLENS_STATE_DIR="$2" \
        python3 "$SERVER" >> "$WORK/mr-server.log" 2>&1 &
    MR_PID=$!
    disown "$MR_PID" 2>/dev/null || true
    for _ in $(seq 1 30); do
        curl -fsS "$MR_BASE/capabilities" >/dev/null 2>&1 && return 0
        sleep 0.3
    done
    return 1
}
trap 'mr_stop; cleanup' EXIT
if ma_start "$MA_OUT" "$MA_STATE"; then
    mr_check maold_1.0 true hidden,lodash "layer-marks: trusted" && mr_check macli_1.0 true hidden,lodash "layer-marks: trusted" \
        && [ -f "$MA_STATE/run-records/.adopted" ] \
        && pass "the first start with a guard-state folder adopts the earlier results by the mode their folder claimed, and writes its marker" \
        || fail "earlier results were not adopted on the first start"
    mr_stop
    mkdir -p "$MA_OUT/malate_1.0"
    cp "$WORK/malate.bom.json" "$MA_OUT/malate_1.0/malate_1.0_bom.json"
    printf '%s' '{"source":"sbom-merge","mode":"MERGE"}' > "$MA_OUT/malate_1.0/.scanmeta.json"
    if ma_start "$MA_OUT" "$MA_STATE"; then
        mr_check malate_1.0 false evil,hidden,lodash && mr_check maold_1.0 true hidden,lodash "layer-marks: trusted" \
            && pass "a later start adopts nothing: a folder copied in after the marker stays received" \
            || fail "a folder copied in after adoption was trusted"
    else
        fail "the adoption server did not start again" "$(tail -5 "$WORK/mr-server.log")"
    fi
    mr_stop
else
    fail "the adoption server did not start" "$(tail -5 "$WORK/mr-server.log")"
fi
# Adoption is once per results folder: a state folder first used with another
# results folder (SBOM_OUTPUT_DIR) still adopts the earlier results of the
# default one the first time it is used, and only those from before the first
# adoption; a later start with it adopts nothing.
MB_STATE="$WORK/mb-state"; MB_OTHER="$WORK/mb-other"; MB_OUT="$WORK/mb-out"
mkdir -p "$MB_STATE" "$MB_OTHER"
cp -r "$WORK/ma-out-nostate" "$MB_OUT"
touch -d '2 days ago' "$MB_OUT"/*/*_bom.json
if ma_start "$MB_OTHER" "$MB_STATE"; then
    mr_stop
    mkdir -p "$MB_OUT/malate_1.0"
    cp "$WORK/malate.bom.json" "$MB_OUT/malate_1.0/malate_1.0_bom.json"
    printf '%s' '{"source":"sbom-merge","mode":"MERGE"}' > "$MB_OUT/malate_1.0/.scanmeta.json"
    touch -d '+1 minute' "$MB_OUT/malate_1.0/malate_1.0_bom.json"
    if ma_start "$MB_OUT" "$MB_STATE"; then
        mr_check maold_1.0 true hidden,lodash "layer-marks: trusted" && mr_check macli_1.0 true hidden,lodash "layer-marks: trusted" \
            && mr_check malate_1.0 false evil,hidden,lodash \
            && pass "a results folder used for the first time after another one adopts its results from before the first adoption, and not one added later" \
            || fail "the earlier results of a second results folder were not adopted once"
        mr_stop
        cp -r "$MB_OUT/malate_1.0" "$MB_OUT/malate2_1.0"
        mv "$MB_OUT/malate2_1.0/malate_1.0_bom.json" "$MB_OUT/malate2_1.0/malate2_1.0_bom.json"
        sed -i 's/"malate"/"malate2"/' "$MB_OUT/malate2_1.0/malate2_1.0_bom.json"
        touch -d '3 days ago' "$MB_OUT/malate2_1.0/malate2_1.0_bom.json"
        if ma_start "$MB_OUT" "$MB_STATE"; then
            mr_check malate2_1.0 false evil,hidden,lodash \
                && pass "a later start with the same results folder adopts nothing" \
                || fail "a results folder was adopted twice"
            mr_stop
        else
            fail "the adoption server did not start again" "$(tail -5 "$WORK/mr-server.log")"
        fi
    else
        fail "the adoption server did not start with the second results folder" "$(tail -5 "$WORK/mr-server.log")"
    fi
else
    fail "the adoption server did not start with the first results folder" "$(tail -5 "$WORK/mr-server.log")"
fi
# Upgrade from the server that kept one marker per state folder: the folder
# it adopted already has records (which name no folder), so it only gets its
# own marker, and a
# result copied in after that adoption with its old time kept (cp -p, unzip)
# stays received. A results folder first seen later, where no SBOM has a
# record, is adopted up to the first adoption's time.
MC_STATE="$WORK/mc-state"; MC_OUT="$WORK/mc-out"; MC_NEW="$WORK/mc-new"
mkdir -p "$MC_STATE"
cp -r "$WORK/ma-out-nostate" "$MC_OUT"
touch -d '5 days ago' "$MC_OUT"/*/*_bom.json
if ma_start "$MC_OUT" "$MC_STATE"; then
    mr_stop
    rm -f "$MC_STATE"/run-records/.adopted-*
    # Records as the server before them wrote them: without their folder.
    for _rec in "$MC_STATE"/run-records/*.json; do
        python3 -c 'import json,sys; p=sys.argv[1]; d=json.load(open(p)); d.pop("folder"); json.dump(d, open(p, "w"))' "$_rec"
    done
    printf '{"adopted": 2, "at": %s}' "$(date -d '4 days ago' +%s)" > "$MC_STATE/run-records/.adopted"
    mkdir -p "$MC_OUT/malate_1.0"
    cp "$WORK/malate.bom.json" "$MC_OUT/malate_1.0/malate_1.0_bom.json"
    printf '%s' '{"source":"sbom-merge","mode":"MERGE"}' > "$MC_OUT/malate_1.0/.scanmeta.json"
    touch -d '6 days ago' "$MC_OUT/malate_1.0/malate_1.0_bom.json"
    if ma_start "$MC_OUT" "$MC_STATE"; then
        mr_check malate_1.0 false evil,hidden,lodash && mr_check maold_1.0 true hidden,lodash "layer-marks: trusted" \
            && [ "$(find "$MC_STATE/run-records" -name '.adopted-*' | wc -l)" = 1 ] \
            && pass "on upgrade, a results folder that already has records without a folder gets its marker only: a result copied in later with its old time kept stays received" \
            || fail "an upgrade adopted a results folder that already had records again"
        mr_stop
    else
        fail "the adoption server did not start after the upgrade" "$(tail -5 "$WORK/mr-server.log")"
    fi
    mkdir -p "$MC_NEW"
    cp -r "$WORK/ma-out-nostate/maold_1.0" "$MC_NEW/"
    # Other bytes than the copy adopted above, so no record matches it.
    printf '\n' >> "$MC_NEW/maold_1.0/maold_1.0_bom.json"
    touch -d '5 days ago' "$MC_NEW/maold_1.0/maold_1.0_bom.json"
    if ma_start "$MC_NEW" "$MC_STATE"; then
        mr_check maold_1.0 true hidden,lodash "layer-marks: trusted" \
            && pass "a results folder first seen later, with no record in it, is adopted" \
            || fail "a new results folder with no records was not adopted"
        mr_stop
    else
        fail "the adoption server did not start with a new results folder" "$(tail -5 "$WORK/mr-server.log")"
    fi
else
    fail "the adoption server did not start (upgrade)" "$(tail -5 "$WORK/mr-server.log")"
fi
# A run record names the results folder it was made for. A results folder
# first seen later that holds a copy of an SBOM recorded for another folder
# still has its own older results adopted; one that already has a record made
# for it gets its marker only.
ME_STATE="$WORK/me-state"; ME_A="$WORK/me-a"; ME_B="$WORK/me-b"
mkdir -p "$ME_STATE" "$ME_B"
cp -r "$WORK/ma-out-nostate" "$ME_A"
touch -d '5 days ago' "$ME_A"/*/*_bom.json
if ma_start "$ME_A" "$ME_STATE"; then
    mr_stop
    cp -rp "$ME_A/maold_1.0" "$ME_B/"
    cp -r "$WORK/ma-out-nostate/macli_1.0" "$ME_B/"
    printf '\n' >> "$ME_B/macli_1.0/macli_1.0_bom.json"
    touch -d '5 days ago' "$ME_B/macli_1.0/macli_1.0_bom.json"
    if ma_start "$ME_B" "$ME_STATE"; then
        mr_check macli_1.0 true hidden,lodash "layer-marks: trusted" && mr_check maold_1.0 true hidden,lodash "layer-marks: trusted" \
            && pass "a results folder first seen later that holds a copy of an SBOM recorded for another folder has its own older results adopted" \
            || fail "a copy of an SBOM recorded for another folder stopped the adoption of a new results folder"
        mr_stop
    else
        fail "the adoption server did not start with the second folder (record identity)" "$(tail -5 "$WORK/mr-server.log")"
    fi
    rm -f "$ME_STATE"/run-records/.adopted-*
    mkdir -p "$ME_A/malate_1.0"
    cp "$WORK/malate.bom.json" "$ME_A/malate_1.0/malate_1.0_bom.json"
    printf '%s' '{"source":"sbom-merge","mode":"MERGE"}' > "$ME_A/malate_1.0/.scanmeta.json"
    touch -d '6 days ago' "$ME_A/malate_1.0/malate_1.0_bom.json"
    if ma_start "$ME_A" "$ME_STATE"; then
        mr_check malate_1.0 false evil,hidden,lodash \
            && pass "a results folder that already has records made for it is not adopted again" \
            || fail "a results folder with its own records was adopted again"
        mr_stop
    else
        fail "the adoption server did not start again (record identity)" "$(tail -5 "$WORK/mr-server.log")"
    fi
else
    fail "the adoption server did not start (record identity)" "$(tail -5 "$WORK/mr-server.log")"
fi
if ma_start "$WORK/ma-out-nostate" "$WORK/no-such-state"; then
    mr_check maold_1.0 false evil,hidden,lodash && [ ! -e "$WORK/no-such-state" ] \
        && [ ! -e "$WORK/ma-out-nostate/.adopted" ] \
        && pass "without a guard-state folder nothing is adopted" \
        || fail "results were adopted without a guard-state folder"
    mr_stop
else
    fail "the server without a state folder did not start" "$(tail -5 "$WORK/mr-server.log")"
fi
# Adoption runs in the background: the server answers its readiness check at
# once, and a run's mode is read only after adoption, so nothing shows or
# keeps an adopted run as received.
MD_OUT="$WORK/md-out"; MD_STATE="$WORK/md-state"
cp -r "$WORK/ma-out-nostate" "$MD_OUT"; mkdir -p "$MD_STATE"
: > "$WORK/mr-server.log"
md_t0=$(date +%s)
export BOMLENS_ADOPT_DELAY=3
ma_start "$MD_OUT" "$MD_STATE"; md_rc=$?
unset BOMLENS_ADOPT_DELAY
md_ready=$(( $(date +%s) - md_t0 ))
if [ "$md_rc" = 0 ]; then
    [ "$md_ready" -lt 5 ] && [ ! -e "$MD_STATE/run-records/.adopted" ] \
        && pass "the server answers while it adopts the earlier results (ready in ${md_ready}s)" \
        || fail "the server did not answer while adopting" "ready in ${md_ready}s"
    mr_check maold_1.0 true hidden,lodash "layer-marks: trusted" && mr_check macli_1.0 true hidden,lodash "layer-marks: trusted" \
        && [ -f "$MD_STATE/run-records/.adopted" ] && grep -q "recording the scan mode of the results already" "$WORK/mr-server.log" \
        && pass "a run read during adoption waits for it and opens with its adopted mode; progress is logged" \
        || fail "a run read during adoption was not given its adopted mode" "$(tail -3 "$WORK/mr-server.log")"
    mr_stop
else
    fail "the adopting server did not start" "$(tail -5 "$WORK/mr-server.log")"
fi
trap cleanup EXIT

# The digest cache: a file written over in place with the same size and its
# mtime put back is hashed again (its ctime moved), and the cache drops its
# least recently used entry one at a time.
if SBOM_OUTPUT_DIR="$MR_OUT" python3 - "$ROOT_DIR" "$WORK" <<'PY'
import os, sys, time
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
p = os.path.join(sys.argv[2], "digest-probe.json")
with open(p, "w") as f:
    f.write('{"a":1}')
first = server._sbom_digest(p)
st = os.stat(p)
time.sleep(0.05)
with open(p, "r+") as f:
    f.write('{"a":2}')
os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
assert os.stat(p).st_size == st.st_size and os.stat(p).st_mtime_ns == st.st_mtime_ns
assert server._sbom_digest(p) != first
server._SBOM_DIGEST_CACHE_CAP = 3
server._sbom_digest_cache.clear()
files = []
for i in range(4):
    q = os.path.join(sys.argv[2], "digest-probe-%d.json" % i)
    with open(q, "w") as f:
        f.write(str(i))
    files.append(q)
for q in files[:3]:
    server._sbom_digest(q)
server._sbom_digest(files[0])  # used again: the least recently used is now files[1]
server._sbom_digest(files[3])
kept = [k[0] for k in server._sbom_digest_cache]
assert len(kept) == 3 and os.path.realpath(files[1]) not in kept and os.path.realpath(files[0]) in kept, kept
PY
then
    pass "the SBOM digest cache sees an in-place rewrite with its mtime put back, and evicts one least recently used entry at a time"
else
    fail "the SBOM digest cache (see assertion above)"
fi


echo "== scan-config sidecar (re-scan settings) =="
# A scan saves how it was launched (source + non-secret toggles) as a dot-prefixed
# sidecar in its run folder, surfaced as `scanConfig` on the done event and on a
# re-opened scan. The sidecar must NOT leak tokens/credentials and must NOT appear
# in the artifact listing/downloads (dot-prefixed, not an ARTIFACT_SUFFIX).
mkdir -p "$OUT/cfg_2.0"
cat > "$OUT/cfg_2.0/cfg_2.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","metadata":{"component":{"name":"cfg","version":"2.0","type":"application"}},
 "components":[{"name":"flask","version":"2.0","type":"library","purl":"pkg:pypi/flask@2.0"}]}
JSON
# Opt-in SPDX export: an allowlisted artifact that must surface in list_results.
cat > "$OUT/cfg_2.0/cfg_2.0_bom.spdx.json" <<'JSON'
{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"cfg",
 "packages":[{"SPDXID":"SPDXRef-Package-flask","name":"flask","versionInfo":"2.0"}]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

run_out = server.run_dir("cfg_2.0")
assert run_out and os.path.isdir(run_out), run_out
cfg = {
    "source": "git-url",
    "target": "https://example.com/acme/widget.git",
    # What the Overview prints as the scan's provenance when `target` cannot say
    # it (an uploaded filename, a scanned folder). Part of the sidecar contract:
    # bomlens.sh writes the same key for CLI runs.
    "sourceLabel": "",
    "project": "cfg",
    "version": "2.0",
    "notice": True,
    "security": True,
    "spdx": True,
    "deepLicense": False,
    "identifyVendored": True,
    "byteStable": True,
}
server.write_scanmeta(run_out, cfg)

# The sidecar lands under the run folder with the dot-prefixed name.
assert os.path.isfile(os.path.join(run_out, server.SCANMETA_NAME)), os.listdir(run_out)
assert server.SCANMETA_NAME.startswith("."), server.SCANMETA_NAME
# It is NOT an artifact suffix, so it can never enter list_results / downloads.
assert not server.SCANMETA_NAME.endswith(server.ARTIFACT_SUFFIXES), server.SCANMETA_NAME

# scanmeta() reads it back verbatim; the exact camelCase contract keys are present.
got = server.scanmeta("cfg_2.0")
assert got == cfg, got
expected_keys = {"source", "target", "sourceLabel", "project", "version",
                 "notice", "security", "spdx", "deepLicense", "identifyVendored",
                 "byteStable"}
assert set(got) == expected_keys, set(got)
# No secret material is ever stored.
assert not any(k in got for k in ("token", "cred", "scanoss_cred", "gitToken",
                                  "SCANOSS_API_KEY")), got

# The sidecar is excluded from the artifact listing and the download bundle.
names = [r["name"] for r in server.list_results("cfg_2.0")]
assert server.SCANMETA_NAME not in names, names
assert "cfg_2.0_bom.json" in names, names
# The SPDX export is an allowlisted artifact suffix, so it is listed/downloadable.
assert "cfg_2.0_bom.spdx.json" in names, names

# scan_detail carries scanConfig for a re-opened scan.
detail = server.scan_detail("cfg_2.0")
assert detail["scanConfig"] == cfg, detail.get("scanConfig")

# A run with no sidecar (pre-feature scan) degrades gracefully to None.
assert server.scanmeta("flat_1.0") is None  # absent -> None
# Traversal ids are refused by the same run_dir barrier.
assert server.scanmeta("../etc") is None
PY
then
    pass "scanConfig sidecar round-trips (camelCase keys, no secrets, excluded from results)"
else
    fail "scan-config sidecar contract is wrong (see assertion above)"
fi
# /scan?id= surfaces scanConfig over the wire, and /results never lists the sidecar.
if curl -fsS "$BASE/scan?id=cfg_2.0" 2>/dev/null | python3 -c "
import sys, json
d = json.load(sys.stdin)
c = d.get('scanConfig')
assert c is not None and c['source'] == 'git-url', c
assert c['identifyVendored'] is True and c['deepLicense'] is False, c
assert c['byteStable'] is True, c
assert 'token' not in c and 'scanoss_cred' not in c, c
"; then
    pass "/scan?id= exposes scanConfig (no secrets)"
else
    fail "/scan?id= did not expose scanConfig"
fi
if curl -fsS "$BASE/results?id=cfg_2.0" 2>/dev/null | python3 -c "
import sys, json
names = [r['name'] for r in json.load(sys.stdin)]
assert '.scanmeta.json' not in names, names
assert 'cfg_2.0_bom.json' in names, names
"; then
    pass "/results omits the .scanmeta.json sidecar"
else
    fail "/results leaked the scan-config sidecar"
fi
curl -fsS -X POST "$BASE/scan-delete?id=cfg_2.0" >/dev/null 2>&1

echo "== recent scans (/scans + /scan) =="
# Reuse the demo fixtures left in OUT: list past scans, re-open one, block traversal.
cat > "$OUT/demo_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","metadata":{"component":{"name":"demo","version":"1.0"}},
 "components":[{"name":"flask","version":"2.0","type":"library","purl":"pkg:pypi/flask@2.0"}]}
JSON
cat > "$OUT/demo_1.0_security.json" <<'JSON'
{"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-1","Severity":"HIGH","PkgName":"flask","InstalledVersion":"2.0"}]}]}
JSON
scans=$(curl -fsS "$BASE/scans" 2>/dev/null)
if echo "$scans" | python3 -c "
import sys, json
d = json.load(sys.stdin)
assert isinstance(d, list) and len(d) >= 1, d
s = next(x for x in d if x['id'] == 'demo_1.0')
assert s['project'] == 'demo' and s['version'] == '1.0', s
assert s['maxSeverity'] == 'HIGH', s
assert s['components'] == 1, s
"; then
    pass "/scans lists past scans with project/version/severity"
else
    fail "/scans summary is wrong" "$scans"
fi
if curl -fsS "$BASE/scan?id=demo_1.0" 2>/dev/null | python3 -c "
import sys, json
d = json.load(sys.stdin)
assert d['ok'] is True and d['sbom']['components'] == 1, d
assert d['security']['TOTAL'] == 1, d
"; then
    pass "/scan?id= re-opens a past scan"
else
    fail "/scan?id= did not return the scan detail"
fi
# An AI SBOM names the model as the document's own component and lists only its
# datasets under components[]. The list must recognise it as an AI scan and
# count the model, or the same scan reads as a plain SBOM of 1 component here
# and as a model of 2 on its own page.
cat > "$OUT/aimodel_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","metadata":{"component":
  {"name":"bert-base-uncased","version":"86b5e093","type":"machine-learning-model"}},
 "components":[{"name":"bookcorpus","version":"d917559b","type":"data"}]}
JSON
scans=$(curl -fsS "$BASE/scans" 2>/dev/null)
detail=$(curl -fsS "$BASE/scan?id=aimodel_1.0" 2>/dev/null)
if echo "$scans" | SCAN_DETAIL="$detail" python3 -c "
import os, sys, json
s = next(x for x in json.load(sys.stdin) if x['id'] == 'aimodel_1.0')
assert s['isAiScan'] is True, s
assert s['componentType'] == 'machine-learning-model', s
assert s['project'] == 'bert-base-uncased' and s['version'] == '86b5e093', s
assert s['components'] == json.loads(os.environ['SCAN_DETAIL'])['sbom']['components'], s
"; then
    pass "/scans reports a root-component AI model as an AI scan, counted as /scan does"
else
    fail "/scans mislabelled an AI SBOM whose model is the root component" "$scans"
fi
curl -fsS -X POST "$BASE/scan-delete?id=aimodel_1.0" >/dev/null 2>&1
c_bad=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/scan?id=../../etc/passwd")
[ "$c_bad" = "400" ] && pass "/scan blocks traversal id (400)" || fail "/scan traversal id returned $c_bad (expected 400)"
c_missing=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/scan?id=nope_9.9")
[ "$c_missing" = "404" ] && pass "/scan unknown id returns 404" || fail "/scan unknown id returned $c_missing (expected 404)"

echo "== source-tree fallback (_files.json artifact + script shape) =="
# The structure-only source tree (_files.json) lets the UI show a source tree
# without the opt-in ScanCode scan. It must be a listed/downloadable artifact and
# re-open with the scan, so the frontend can fetch it (it prefers _scancode when
# both exist; here only _files is present).
cat > "$OUT/demo_1.0_files.json" <<'JSON'
{"files":[{"path":"src","type":"directory"},{"path":"src/main.py","type":"file"}]}
JSON
if curl -fsS "$BASE/results" 2>/dev/null | python3 -c "
import sys, json
names = [r['name'] for r in json.load(sys.stdin)]
assert 'demo_1.0_files.json' in names, names
"; then
    pass "/results lists the _files.json source tree"
else
    fail "/results did not list _files.json"
fi
if curl -fsS "$BASE/file?name=demo_1.0_files.json" 2>/dev/null | python3 -c "
import sys, json
d = json.load(sys.stdin)
assert any(f['type'] == 'file' for f in d['files']), d
"; then
    pass "/file serves the _files.json source tree"
else
    fail "/file did not serve _files.json"
fi
if curl -fsS "$BASE/scan?id=demo_1.0" 2>/dev/null | python3 -c "
import sys, json
d = json.load(sys.stdin)
names = [r['name'] for r in d['results']]
assert 'demo_1.0_files.json' in names, names
"; then
    pass "/scan?id= re-open includes the _files.json source tree"
else
    fail "/scan?id= re-open omitted _files.json"
fi
rm -f "$OUT/demo_1.0_files.json"

# The scanner script emits the ScanCode 'files[]' shape the frontend parser
# consumes, with noise dirs (.git/node_modules) pruned.
sft_dir="$WORK/sft-src"
mkdir -p "$sft_dir/app/sub" "$sft_dir/.git/objects" "$sft_dir/node_modules/dep"
: > "$sft_dir/app/main.py"
: > "$sft_dir/app/sub/util.go"
: > "$sft_dir/node_modules/dep/index.js"
: > "$sft_dir/.git/objects/blob"
if bash "$ROOT_DIR/docker/lib/source-file-tree.sh" "$sft_dir" "$WORK/sft.json" >/dev/null 2>&1 \
   && python3 -c "
import json
d = json.load(open('$WORK/sft.json'))
paths = {f['path'] for f in d['files']}
types = {f['type'] for f in d['files']}
assert 'app/main.py' in paths and 'app/sub/util.go' in paths, paths
assert 'app' in paths, paths
assert not any('node_modules' in p or '.git' in p for p in paths), paths
assert types <= {'file', 'directory'}, types
"; then
    pass "source-file-tree.sh emits a pruned ScanCode-shaped files[] tree"
else
    fail "source-file-tree.sh output is wrong" "$(cat "$WORK/sft.json" 2>/dev/null)"
fi

# D-6 regression: the EPSS sidecar (_security_epss.json) must be deleted with the
# rest of a flat scan's artifacts. It was absent from ARTIFACT_SUFFIXES, so
# /scan-delete walked past it and left the file orphaned to accumulate on disk.
cat > "$OUT/demo_1.0_security_epss.json" <<'JSON'
{"items":[{"cve":"CVE-2020-0001","epss":0.12,"percentile":0.5}]}
JSON

# /scan-delete removes a past scan's artifacts, and fails closed on a bad id.
# The delete builds an OUTPUT_DIR path from the id, so cover the traversal guard.
del_bad=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/scan-delete?id=../../etc/passwd")
[ "$del_bad" = "400" ] && pass "/scan-delete blocks traversal id (400)" || fail "/scan-delete traversal id returned $del_bad (expected 400)"
del_resp=$(curl -fsS -X POST "$BASE/scan-delete?id=demo_1.0" 2>/dev/null)
if echo "$del_resp" | python3 -c "
import sys, json
d = json.load(sys.stdin)
assert d['deleted'] == 'demo_1.0' and d['removed'] >= 1, d
"; then
    pass "/scan-delete removes the scan's artifacts"
else
    fail "/scan-delete did not delete the scan" "$del_resp"
fi
if [ ! -f "$OUT/demo_1.0_bom.json" ] && [ ! -f "$OUT/demo_1.0_security_epss.json" ]; then
    pass "/scan-delete left no artifact behind (incl. the EPSS sidecar)"
else
    fail "demo_1.0 artifacts still present after delete" "$(ls "$OUT"/demo_1.0_* 2>/dev/null)"
fi

echo "== Host/Origin: a DNS-rebound or cross-site browser request is rejected =="
# Loopback binding alone does not stop DNS rebinding — a page at a domain that
# resolves to 127.0.0.1 still reaches this port, with the browser sending that
# domain as Host. Host is checked on every request; Origin additionally covers
# a classic cross-site POST, where Host is correctly this server but Origin
# names the page that issued the request.
h_code=$(curl -s -o /dev/null -w '%{http_code}' -H "Host: evil.example" "$BASE/capabilities")
[ "$h_code" = "403" ] && pass "a forged Host header is rejected (403)" || fail "forged Host returned $h_code (expected 403)"

cat > "$OUT/hostcheck_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}
JSON
o_code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Origin: http://evil.example" "$BASE/scan-delete?id=hostcheck_1.0")
[ "$o_code" = "403" ] && pass "a cross-site Origin on /scan-delete is rejected (403)" || fail "cross-site Origin returned $o_code (expected 403)"
[ -f "$OUT/hostcheck_1.0_bom.json" ] && pass "the rejected /scan-delete did not actually delete anything" || fail "scan-delete ran despite the rejected Origin"

del_ok=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/scan-delete?id=hostcheck_1.0")
[ "$del_ok" = "200" ] && pass "the same request with no Origin (an ordinary browser/curl call) still succeeds" || fail "legitimate scan-delete (no Origin) returned $del_ok (expected 200)"

es_code=$(curl -s -o /dev/null -w '%{http_code}' -N -H "Origin: http://evil.example" "$BASE/scan-stream?project=hostcheck2&version=1.0&source=current-dir")
[ "$es_code" = "403" ] && pass "a cross-site Origin on /scan-stream is rejected (403) before any scan starts" || fail "cross-site Origin on /scan-stream returned $es_code (expected 403)"
del_gone=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/scan?id=demo_1.0")
[ "$del_gone" = "404" ] && pass "deleted scan is gone (404)" || fail "deleted scan returned $del_gone (expected 404)"
rm -f "$OUT"/demo_1.0_*

echo "== per-run subfolder layout (OUTPUT_DIR/<run_id>/) =="
# New disk layout: each scan's artifacts live in a per-run folder named by the
# run_id (default {prefix}, e.g. demo_1.0). Files inside stay named by the
# {prefix}. The summary helpers (sbom_summary/security_summary/...) take the
# run_id (folder name), glob the folder by suffix, and the /file, /download-all,
# /scan, /scans, /scan-delete endpoints all address a scan by its run_id.
mkdir -p "$OUT/demo_1.0"
cat > "$OUT/demo_1.0/demo_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX",
 "metadata":{"component":{"bom-ref":"root","name":"demo","version":"1.0","type":"application"}},
 "components":[
   {"bom-ref":"pkg:pypi/flask@2.0","name":"flask","version":"2.0","type":"library","purl":"pkg:pypi/flask@2.0"},
   {"bom-ref":"pkg:pypi/werkzeug@2.0","name":"werkzeug","version":"2.0","type":"library","purl":"pkg:pypi/werkzeug@2.0"}
 ],
 "dependencies":[
   {"ref":"root","dependsOn":["pkg:pypi/flask@2.0"]},
   {"ref":"pkg:pypi/flask@2.0","dependsOn":["pkg:pypi/werkzeug@2.0"]}
 ]}
JSON
cat > "$OUT/demo_1.0/demo_1.0_security.json" <<'JSON'
{"Results":[{"Vulnerabilities":[
  {"VulnerabilityID":"CVE-1","Severity":"CRITICAL","PkgName":"werkzeug","InstalledVersion":"2.0","PkgIdentifier":{"PURL":"pkg:pypi/werkzeug@2.0"}}
]}]}
JSON
cat > "$OUT/demo_1.0/demo_1.0_security_epss.json" <<'JSON'
{"CVE-1":{"epss":0.91,"kev":true}}
JSON
# Regression: _yocto_vex.json was missing from ARTIFACT_SUFFIXES, so a real
# deliverable (entrypoint.sh's own ARTIFACTS array already treats it as one)
# was invisible in /scan, undeletable via /scan-delete, and absent from
# /download-all's bundle.
cat > "$OUT/demo_1.0/demo_1.0_yocto_vex.json" <<'JSON'
{"judgements":{"fixed":3,"notAffected":1,"affected":0},"unresolved":2}
JSON
# A timestamped run: the folder name (demo_1.0_20260101-120000) differs from the
# file prefix (demo_1.0), proving the helpers resolve artifacts by suffix glob,
# not by deriving the filename from the folder name.
mkdir -p "$OUT/demo_1.0_20260101-120000"
cat > "$OUT/demo_1.0_20260101-120000/demo_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","metadata":{"component":{"name":"demo","version":"1.0","type":"application"}},
 "components":[{"name":"flask","version":"2.0","type":"library","purl":"pkg:pypi/flask@2.0"}]}
JSON
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
# Helpers take the run_id (folder name) and glob the folder by suffix.
demo = {r["name"]: r for r in server.sbom_summary("demo_1.0")["componentList"]}
assert demo["flask"]["scope"] == "direct", demo["flask"]
assert demo["werkzeug"]["scope"] == "transitive", demo["werkzeug"]
assert demo["werkzeug"]["maxSeverity"] == "CRITICAL", demo["werkzeug"]
v = {x["id"]: x for x in server.security_summary("demo_1.0")["vulnerabilities"]}
assert v["CVE-1"]["epss"] == 0.91 and v["CVE-1"]["kev"] is True, v["CVE-1"]
# run_file resolves the artifact INSIDE the run folder.
rf = server.run_file("demo_1.0", "_bom.json")
assert rf and rf.endswith("/demo_1.0/demo_1.0_bom.json"), rf
# Timestamped run: folder name != file prefix, resolved by suffix glob.
ts = server.sbom_summary("demo_1.0_20260101-120000")
assert ts and ts["components"] == 1, ts
tf = server.run_file("demo_1.0_20260101-120000", "_bom.json")
assert tf and tf.endswith("/demo_1.0_20260101-120000/demo_1.0_bom.json"), tf
# Path-traversal barriers: a run_id with separators/.. resolves to nothing, and
# a name that is not a bare basename is refused.
assert server.run_dir("../etc") is None
assert server.run_dir("a/b") is None
assert server.run_file("../etc", "_bom.json") is None
assert server.run_artifact_path("demo_1.0", "../x") is None
assert server.run_artifact_path("demo_1.0", "a/b") is None
PY
then
    pass "subfolder helpers resolve by run_id + suffix glob (incl. timestamped folder; traversal refused)"
else
    fail "subfolder layout helper resolution is wrong (see assertion above)"
fi
# /scans walks the subfolders and lists each by its folder name (run_id).
scans=$(curl -fsS "$BASE/scans" 2>/dev/null)
if echo "$scans" | python3 -c "
import sys, json
d = json.load(sys.stdin)
s = next(x for x in d if x['id'] == 'demo_1.0')
assert s['project'] == 'demo' and s['version'] == '1.0', s
assert s['maxSeverity'] == 'CRITICAL' and s['components'] == 2, s
t = next(x for x in d if x['id'] == 'demo_1.0_20260101-120000')
assert t['project'] == 'demo' and t['components'] == 1, t
"; then
    pass "/scans lists each run subfolder by its folder name (run_id)"
else
    fail "/scans did not list the run subfolders" "$scans"
fi
# The listing carries the input the scan ran with, from the run-folder sidecar.
# Without it an analyzed supplier SBOM is indistinguishable from a source scan:
# both declare "application" as the root component type, so the UI called the
# submitted SBOM a Source scan.
cat > "$OUT/demo_1.0/.scanmeta.json" <<'JSON'
{"source":"sbom-upload","sourceLabel":"vendor.cdx.json","project":"demo","version":"1.0"}
JSON
scans=$(curl -fsS "$BASE/scans" 2>/dev/null)
if echo "$scans" | python3 -c "
import sys, json
d = json.load(sys.stdin)
s = next(x for x in d if x['id'] == 'demo_1.0')
assert s['inputSource'] == 'sbom-upload', s
# A run with no sidecar reports null rather than guessing.
t = next(x for x in d if x['id'] == 'demo_1.0_20260101-120000')
assert t['inputSource'] is None, t
"; then
    pass "/scans reports the saved input source (null when there is no sidecar)"
else
    fail "/scans did not report inputSource" "$scans"
fi
rm -f "$OUT/demo_1.0/.scanmeta.json"
# /scan?id=<run_id> re-opens the scan from its folder.
if curl -fsS "$BASE/scan?id=demo_1.0" 2>/dev/null | python3 -c "
import sys, json
d = json.load(sys.stdin)
assert d['ok'] is True and d['id'] == 'demo_1.0', d
assert d['sbom']['components'] == 2 and d['security']['TOTAL'] == 1, d
names = [r['name'] for r in d['results']]
assert 'demo_1.0_security_epss.json' in names, names
assert 'demo_1.0_yocto_vex.json' in names, names
assert d['yoctoVex'] == {'fixed': 3, 'notAffected': 1, 'affected': 0, 'unresolved': 2}, d['yoctoVex']
"; then
    pass "/scan?id=<run_id> re-opens a subfolder scan with its artifacts"
else
    fail "/scan?id=<run_id> did not return the subfolder scan"
fi
# /file?id=<run_id>&name=<basename> serves an artifact from the run folder.
if curl -fsS "$BASE/file?id=demo_1.0&name=demo_1.0_security.json" 2>/dev/null | python3 -c "
import sys, json
d = json.load(sys.stdin)
assert d['Results'][0]['Vulnerabilities'][0]['VulnerabilityID'] == 'CVE-1', d
"; then
    pass "/file?id=&name= serves an artifact from the run folder"
else
    fail "/file?id=&name= did not serve the subfolder artifact"
fi
# Timestamped folder: /file by folder-name id + prefix-named file.
fc=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/file?id=demo_1.0_20260101-120000&name=demo_1.0_bom.json")
[ "$fc" = "200" ] && pass "/file resolves a prefix-named file in a timestamped folder" || fail "/file timestamped folder returned $fc (expected 200)"
# /download-all?id=<run_id> bundles only that run folder's artifacts.
curl -fsS "$BASE/download-all?id=demo_1.0" -o "$WORK/dl.zip" 2>/dev/null
if python3 -c "
import zipfile
names = set(zipfile.ZipFile('$WORK/dl.zip').namelist())
assert {'demo_1.0_bom.json','demo_1.0_security.json','demo_1.0_security_epss.json','demo_1.0_yocto_vex.json'} <= names, names
"; then
    pass "/download-all?id=<run_id> zips the run folder's artifacts"
else
    fail "/download-all?id=<run_id> bundle is wrong"
fi
# /file path-traversal: a name that is not a bare basename is 404 regardless of id.
fc_trav=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/file?id=demo_1.0&name=../../etc/passwd")
[ "$fc_trav" = "404" ] && pass "/file blocks a traversal name even with a valid id (404)" || fail "/file traversal name returned $fc_trav (expected 404)"
fc_id=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/file?id=../etc&name=demo_1.0_bom.json")
[ "$fc_id" = "404" ] && pass "/file with a traversal id does not escape (404)" || fail "/file traversal id returned $fc_id (expected 404)"

echo "== backward compatibility: legacy flat layout (OUTPUT_DIR/{prefix}_*) =="
# Pre-upgrade scans wrote artifacts flat in OUTPUT_DIR (no run folder). They must
# keep listing, re-opening, downloading, serving (with id omitted OR supplied),
# and deleting — the helpers fall back to the flat {prefix}_* layout.
cat > "$OUT/legacy_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","metadata":{"component":{"name":"legacy","version":"1.0","type":"application"}},
 "components":[{"name":"openssl","version":"3.0","type":"library","purl":"pkg:generic/openssl@3.0"}]}
JSON
cat > "$OUT/legacy_1.0_security.json" <<'JSON'
{"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-L","Severity":"MEDIUM","PkgName":"openssl","InstalledVersion":"3.0"}]}]}
JSON
# Same _yocto_vex.json regression as the subfolder fixture above, but here the
# flat-layout delete path matters: it iterates ARTIFACT_SUFFIXES to remove each
# {prefix}_* file individually (no whole-folder rmtree), so a missing suffix
# leaves this exact kind of file orphaned on disk.
cat > "$OUT/legacy_1.0_yocto_vex.json" <<'JSON'
{"judgements":{"fixed":1,"notAffected":0,"affected":0},"unresolved":0}
JSON
if curl -fsS "$BASE/scans" 2>/dev/null | python3 -c "
import sys, json
s = next(x for x in json.load(sys.stdin) if x['id'] == 'legacy_1.0')
assert s['project'] == 'legacy' and s['maxSeverity'] == 'MEDIUM' and s['components'] == 1, s
"; then
    pass "/scans lists a legacy flat scan by its {prefix} id"
else
    fail "/scans dropped the legacy flat scan"
fi
if curl -fsS "$BASE/scan?id=legacy_1.0" 2>/dev/null | python3 -c "
import sys, json
d = json.load(sys.stdin)
assert d['ok'] is True and d['sbom']['components'] == 1 and d['security']['TOTAL'] == 1, d
"; then
    pass "/scan?id= re-opens a legacy flat scan"
else
    fail "/scan?id= did not re-open the legacy flat scan"
fi
lc_noid=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/file?name=legacy_1.0_bom.json")
[ "$lc_noid" = "200" ] && pass "/file (id omitted) serves a legacy flat artifact" || fail "/file id-omitted legacy returned $lc_noid (expected 200)"
lc_id=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/file?id=legacy_1.0&name=legacy_1.0_bom.json")
[ "$lc_id" = "200" ] && pass "/file (id supplied, no folder) falls back to the legacy flat artifact" || fail "/file id-supplied legacy returned $lc_id (expected 200)"
curl -fsS "$BASE/download-all?id=legacy_1.0" -o "$WORK/dl-legacy.zip" 2>/dev/null
if python3 -c "
import zipfile
names = set(zipfile.ZipFile('$WORK/dl-legacy.zip').namelist())
assert {'legacy_1.0_bom.json','legacy_1.0_security.json','legacy_1.0_yocto_vex.json'} <= names, names
"; then
    pass "/download-all?id= bundles a legacy flat scan"
else
    fail "/download-all?id= legacy bundle is wrong"
fi

echo "== delete: subfolder removes the run folder, legacy removes flat {prefix}_* =="
del_sub=$(curl -fsS -X POST "$BASE/scan-delete?id=demo_1.0" 2>/dev/null)
if echo "$del_sub" | python3 -c "
import sys, json
d = json.load(sys.stdin)
assert d['deleted'] == 'demo_1.0' and d['removed'] >= 2, d
"; then
    pass "/scan-delete removes a subfolder scan's artifacts"
else
    fail "/scan-delete did not delete the subfolder scan" "$del_sub"
fi
[ ! -d "$OUT/demo_1.0" ] && pass "/scan-delete removed the whole run folder" || fail "run folder still present after delete"
del_gone=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/scan?id=demo_1.0")
[ "$del_gone" = "404" ] && pass "deleted subfolder scan is gone (404)" || fail "deleted subfolder scan returned $del_gone (expected 404)"
curl -fsS -X POST "$BASE/scan-delete?id=demo_1.0_20260101-120000" >/dev/null 2>&1
del_legacy=$(curl -fsS -X POST "$BASE/scan-delete?id=legacy_1.0" 2>/dev/null)
if echo "$del_legacy" | python3 -c "
import sys, json
d = json.load(sys.stdin)
assert d['deleted'] == 'legacy_1.0' and d['removed'] >= 1, d
"; then
    pass "/scan-delete removes a legacy flat scan's {prefix}_* artifacts"
else
    fail "/scan-delete did not delete the legacy flat scan" "$del_legacy"
fi
if [ ! -f "$OUT/legacy_1.0_bom.json" ] && [ ! -f "$OUT/legacy_1.0_yocto_vex.json" ]; then
    pass "/scan-delete left no legacy flat artifact behind (incl. yocto_vex)"
else
    fail "legacy flat artifacts still present after delete" "$(ls "$OUT"/legacy_1.0_* 2>/dev/null)"
fi

echo "== /scan-stream SSE contract (stub scanner via SBOM_RUN_SCAN) =="
# The SSE scan stream was previously exercised only by the container-based
# tests/test-web-e2e.sh, which is gated to push/dispatch CI — so the protocol
# the frontend depends on (log/progress/error events, one terminal `done`
# payload, cancel-on-disconnect) had no always-on coverage. A second server
# instance runs with SBOM_RUN_SCAN pointing at a stub scanner whose behavior
# each test selects through a control file, so every branch is reachable
# without Docker.
PORT2=$((PORT + 1))
BASE2="http://127.0.0.1:${PORT2}"
OUT2="$WORK/out2"; mkdir -p "$OUT2"
STUB_MODE_FILE="$WORK/stub-mode"
STUB_HEARTBEAT="$WORK/stub-heartbeat"
mkdir -p "$WORK/bin"
cat > "$WORK/bin/run-scan" <<'STUB'
#!/bin/bash
# Stub scanner for the SSE contract tests. Reads its behavior from the control
# file each run; writes the bom artifact into $PWD (the server sets cwd to the
# per-run output folder, exactly like the real run-scan).
mode="$(cat "$STUB_MODE_FILE" 2>/dev/null || echo ok)"
echo "[stub] scanning ${PROJECT_NAME} ${PROJECT_VERSION} (mode=$mode)"
# Record the upload-relevant env the server passed, so the contract test can
# assert the web upload params map to the run-scan environment.
{ echo "UPLOAD_ENABLED=${UPLOAD_ENABLED:-}"
  echo "UPLOAD_TARGET=${UPLOAD_TARGET:-}"
  echo "API_URL=${API_URL:-}"
  echo "API_KEY=${API_KEY:-}"
  echo "TRUSCA_PROJECT_ID=${TRUSCA_PROJECT_ID:-}"
  echo "AI_USAGE_CONTEXT=${AI_USAGE_CONTEXT:-}"
  echo "CONFORMANCE_PROFILE=${CONFORMANCE_PROFILE:-}"
  echo "PROJECT_LICENSE=${PROJECT_LICENSE:-}"
  echo "SBOM_AUTHOR=${SBOM_AUTHOR:-}"
  echo "PRODUCT_SUPPLIER=${PRODUCT_SUPPLIER:-}"
  echo "CYCLONEDX_SPEC_VERSION=${CYCLONEDX_SPEC_VERSION:-}"
  echo "REPORT_LANG=${REPORT_LANG:-}"
  echo "DETECTION=${DETECTION:-}"
  echo "BOMLENS_BUILD_TOOL=${BOMLENS_BUILD_TOOL:-}"
  echo "MODE=${MODE:-}"
  echo "TARGET_FILE=${TARGET_FILE:-}"
  echo "TARGET_DIR=${TARGET_DIR:-}"
  echo "ANALYZE_SBOM=${ANALYZE_SBOM:-}"
  echo "YOCTO_BUILD_DIR=${YOCTO_BUILD_DIR:-}"
  echo "YOCTO_FROM_BUILD=${YOCTO_FROM_BUILD:-}"
  echo "DATASET_REF=${DATASET_REF:-}"
  echo "AI_DECLARATION_FILE=${AI_DECLARATION_FILE:-}"
  echo "REACHABILITY=${REACHABILITY:-}"
  echo "GENERATE_SECURITY=${GENERATE_SECURITY:-}"
  echo "DECLARED_COMPONENTS_SKIP=${DECLARED_COMPONENTS_SKIP:-}"
  echo "DECLARED_COMPONENTS_FILES=${DECLARED_COMPONENTS_FILES:-}"
  echo "DECLARED_COMPONENTS_LABELS=${DECLARED_COMPONENTS_LABELS:-}"
  # Read while the scan runs: the server removes its copy once the scan ends.
  echo "DECLARED_FILE_CONTENT=$([ -n "${DECLARED_COMPONENTS_FILES:-}" ] && cat "$DECLARED_COMPONENTS_FILES" 2>/dev/null)"
  echo "DECLARED_FILE_MODE=$([ -n "${DECLARED_COMPONENTS_FILES:-}" ] && python3 -c 'import os,sys; print(oct(os.stat(sys.argv[1]).st_mode & 0o777))' "$DECLARED_COMPONENTS_FILES" 2>/dev/null)"
  # Counted here, while the scan is running: an extracted upload tree is removed
  # once the scan finishes, so a later check would always find it empty.
  echo "MODEL_RESOLVE=${MODEL_RESOLVE:-}"
  echo "TARGET_DIR_FILES=$([ -n "${TARGET_DIR:-}" ] && find "$TARGET_DIR" -type f 2>/dev/null | wc -l | tr -d ' ' || echo 0)"; } > "${STUB_ENV_FILE:-/dev/null}"
write_bom() {
    printf '{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"library","name":"a","version":"1"},{"type":"library","name":"b","version":"2"}]}' \
        > "${PROJECT_NAME}_${PROJECT_VERSION}_bom.json"
}
case "$mode" in
    ok) write_bom; echo "[stub] done" ;;
    progress) echo "[firmware-cvedb-progress] 42%"; write_bom ;;
    waitturn|waithang)
        # The scanner waiting for another scan of the same folder
        # (docker/entrypoint.sh), then starting once that one has ended.
        echo "[INFO] Another scan of this folder is running (a command-line scan, process 4242 on this computer); this scan waits for it to finish, so that neither one sees the other's build files. Cancel this scan to stop waiting."
        if [ "$mode" = waithang ]; then
            i=0
            while [ "$i" -lt 100 ]; do
                date +%s >> "$STUB_HEARTBEAT"
                sleep 0.2
                i=$((i + 1))
            done
        fi
        sleep 0.5
        echo "[INFO] The earlier scan of this folder has finished; this scan starts now."
        write_bom
        ;;
    deepcve-progress) echo "[deep-cve-progress] 55%"; write_bom ;;
    fail) echo "[stub] scanner exploded" >&2; exit 1 ;;
    # source-detect.sh's android_sdk_image_missing, then the scan stops.
    android-missing)
        echo "[ERROR] ANDROID_SDK_IMAGE_MISSING: Android SDK image not found: bomlens-android-sdk34:latest"
        echo "        The scan stopped before building."
        exit 1 ;;
    android-other)
        echo "[ERROR] ANDROID_SDK_IMAGE_MISSING: Android SDK image not found: other-image34:latest"
        exit 1 ;;
    # entrypoint.sh's declared-components refusal: the step's reasons, its
    # [ERROR] lines, and the SBOM written so far kept as _bom.refused.json.
    declared-refused)
        write_bom
        mv "${PROJECT_NAME}_${PROJECT_VERSION}_bom.json" "${PROJECT_NAME}_${PROJECT_VERSION}_bom.refused.json"
        echo "[declared-components] ERROR: sbom-declared.cdx.json (at the scan target root): component 'fw-app' 1.0: bomlens:artifact out/fw-app.bin does not exist"
        echo "[declared-components] ERROR: sbom-declared.cdx.json (at the scan target root): component 'hal': bomlens:origin is missing"
        echo "[declared-components] ERROR: sbom-declared.cdx.json (at the scan target root): component 'fw': the SHA-256 hash it gives does not match out/fw.bin (the file has aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa)"
        echo "[ERROR] the declared components were refused (reasons above), so the SBOM is not complete. Fix the declaration file and scan again."
        echo "[ERROR] The SBOM without them is kept as ${PROJECT_NAME}_${PROJECT_VERSION}_bom.refused.json, not as ${PROJECT_NAME}_${PROJECT_VERSION}_bom.json."
        exit 1
        ;;
    # The declaration step failed for a reason other than a refusal (exit
    # other than 3): the SBOM is renamed all the same, with no reason lines.
    declared-error)
        write_bom
        mv "${PROJECT_NAME}_${PROJECT_VERSION}_bom.json" "${PROJECT_NAME}_${PROJECT_VERSION}_bom.refused.json"
        echo "[ERROR] the declared components could not be added to the SBOM (see above)."
        exit 1
        ;;
    # An SBOM holding one component a declaration file added, one the scan found.
    declared-ok)
        printf '%s' '{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"application","name":"fw-app","version":"1.0","properties":[{"name":"bomlens:declared","value":"true"},{"name":"bomlens:origin","value":"first-party"}]},{"type":"library","name":"hal","version":"2.1","properties":[{"name":"bomlens:declared","value":"true"},{"name":"bomlens:origin","value":"third-party"}]},{"type":"library","name":"zlib","version":"1.3","properties":[{"name":"bomlens:origin","value":"first-party"}]}]}' \
            > "${PROJECT_NAME}_${PROJECT_VERSION}_bom.json"
        ;;
    # Mirrors #109's Node fallback quality gate: an [ERROR] block explaining
    # what happened, then a separate one-line [ERROR] right before exit. Both
    # must reach the failed-scan card, not just the last ("see above") line.
    error-block)
        echo "[ERROR] The dependency resolver failed and the fallback scan found none of the project's declared dependencies."
        echo "        Commit a lockfile that matches package.json, or run 'npm install' once so a resolvable lockfile is present, then re-scan."
        echo "[ERROR] fallback SBOM discarded (see above)."
        exit 1
        ;;
    # The real merged text of #109's apply_node_fallback_quality_gate
    # (docker/lib/source-detect.sh), verbatim -- this is what actually reaches
    # a web UI scan's log today, not a stand-in.
    error-block-real)
        echo "[ERROR] The dependency resolver failed and the fallback scan found none of the project's declared dependencies (direct-deps-only manifest reading), so the result would misrepresent the scan as covering the dependency tree when it covers none of it."
        echo "        Commit a lockfile (package-lock.json, npm-shrinkwrap.json, yarn.lock or pnpm-lock.yaml) that matches package.json if one is missing, or run 'npm install'/'pnpm install' once so a resolvable lockfile is present, then re-scan."
        echo "        Or scan from an environment where cdxgen itself can run (Docker access for the web UI's source scan; a working docker.sock for the CLI's transitive resolution) instead of relying on this direct-deps-only fallback."
        exit 1
        ;;
    # A raw upstream HTTP response body (as the TRUSCA/Dependency-Track upload
    # failure paths print) must never reach the card, indented or not.
    error-response-leak)
        echo "[ERROR] TRUSCA ingest failed (HTTP 500)"
        echo "Response: {\"secret\": \"do-not-leak-me\"}"
        exit 1
        ;;
    # An image the registry would not hand over: the scanner's first line, then
    # the provider listing the reader prints indented underneath.
    error-image-denied)
        echo "[ERROR] syft could not read the image acme/app:1.0: the registry refused access. Sign in with SYFT_REGISTRY_AUTH_USERNAME and SYFT_REGISTRY_AUTH_PASSWORD."
        echo "  unable to load image: unable to use OciRegistry source: ***"
        echo "    - docker: could not get image: Error response from daemon: pull access denied for acme/app"
        echo "    - podman: unavailable"
        exit 1
        ;;
    # Warnings and an error that carry exactly what a diagnostics summary must
    # not repeat: a home-directory user name, a Bearer token, a URL with
    # credentials, an Authorization header.
    diag-leak)
        echo "[WARN] cannot read /Users/alice/secretproj/pom.xml"
        echo "[WARN] retry with Authorization: Bearer abcdef1234567890abcdef1234567890"
        echo "[WARN] fetched https://deploy:pa55w0rd@example.com/x?token=s3cr3ttoken1234"
        echo "[WARN] cannot open C:\\Users\\bob\\proj\\build.gradle"
        # A value no other mask would catch, on a line that is not the last one.
        echo "[WARN] Authorization: custom-scheme opaquevalue-onlyhere"
        echo "[WARN] pushed with ghp_AbCdEfGhIjKlMnOpQrStUvWxYz012345 and password=hunter2"
        # Not credentials: an image digest must survive.
        echo "[WARN] base image ghcr.io/example/app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef is old"
        echo "[ERROR] boom at /home/carol/work with Bearer zzzzzzzzzzzzzzzzzzzzzzzzzz"
        exit 1
        ;;
    hang)
        i=0
        while [ "$i" -lt 100 ]; do
            date +%s >> "$STUB_HEARTBEAT"
            echo "[stub] tick $i"
            sleep 0.2
            i=$((i + 1))
        done
        ;;
    silent)
        # A build that prints nothing: only the heartbeat file shows it runs.
        # A partial artifact is already in the run folder (the cwd).
        echo '{"bomFormat":"CycloneDX","components":[]}' > "${PROJECT_NAME}_${PROJECT_VERSION}_bom.json"
        i=0
        while [ "$i" -lt 100 ]; do
            date +%s >> "$STUB_HEARTBEAT"
            sleep 0.2
            i=$((i + 1))
        done
        ;;
esac
STUB
chmod +x "$WORK/bin/run-scan"

# A Yocto build directory, offered to the stub server as a picked scan target.
# Pointing the directory input at one must analyze the image SBOM the build
# published instead of scanning the build tree — the same decision the CLI makes
# (scripts/bomlens.sh), which is why the detection lives in both.
YOCTOROOT="$WORK/poky-build"
mkdir -p "$YOCTOROOT/conf" "$YOCTOROOT/tmp/deploy/images/qemux86-64"
echo 'BBLAYERS = "x"' > "$YOCTOROOT/conf/bblayers.conf"
printf '%s' '{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[{"type":"Tool","name":"bitbake"}]}' \
    > "$YOCTOROOT/tmp/deploy/images/qemux86-64/core-image-minimal.rootfs.spdx.json"
# A second picked folder that is NOT a Yocto build, to prove an ordinary
# directory scan still goes to ROOTFS.
PLAINROOT="$WORK/plainroot"; mkdir -p "$PLAINROOT/etc"; echo 'ID=debian' > "$PLAINROOT/etc/os-release"

SRV2_PID=""
cleanup2() { [ -n "$SRV2_PID" ] && kill "$SRV2_PID" 2>/dev/null; }
trap 'cleanup2; cleanup' EXIT
SBOM_OUTPUT_DIR="$OUT2" UI_PORT="$PORT2" SBOM_UI_HOST_DIR="$WORK" \
    SBOM_UI_SCAN_ROOTS="$YOCTOROOT|/host/poky-build
$PLAINROOT|/host/plainroot" \
    SBOM_RUN_SCAN="$WORK/bin/run-scan" SBOM_DOCKER_SOCK="$WORK/no-such.sock" \
    SBOM_LIB_DIR="$WORK/no-such-lib" BOMLENS_REATTACH_GRACE=2 \
    STUB_MODE_FILE="$STUB_MODE_FILE" STUB_HEARTBEAT="$STUB_HEARTBEAT" \
    STUB_ENV_FILE="$WORK/stub-env" \
    DECLARED_COMPONENTS_FILES="$WORK/not-from-the-request.json" DECLARED_COMPONENTS_SKIP=1 \
    python3 "$SERVER" > "$WORK/server2.log" 2>&1 &
SRV2_PID=$!
disown "$SRV2_PID" 2>/dev/null || true
ready2=0
for _ in $(seq 1 30); do
    if curl -fsS "$BASE2/capabilities" >/dev/null 2>&1; then ready2=1; break; fi
    kill -0 "$SRV2_PID" 2>/dev/null || { echo "[ERROR] SSE server exited early:"; cat "$WORK/server2.log"; exit 1; }
    sleep 0.3
done
[ "$ready2" = 1 ] && pass "stub-scanner server is up" || { fail "stub-scanner server did not become ready" "$(tail -5 "$WORK/server2.log")"; exit 1; }

# Fetch one SSE stream (headers + body) and normalize the events to a JSON
# array [{"event":..., "data":<parsed>}] for python3 assertions.
sse_events() { # $1=query-string  -> writes $WORK/sse-headers, prints events JSON
    curl -sN -D "$WORK/sse-headers" "$BASE2/scan-stream?$1" | python3 -c '
import sys, json
events, ev, data = [], None, []
for line in sys.stdin:
    line = line.rstrip("\n")
    if line.startswith("event: "):
        ev = line[len("event: "):]
    elif line.startswith("data: "):
        data.append(line[len("data: "):])
    elif line == "" and ev is not None:
        try:
            parsed = json.loads("\n".join(data)) if data else None
        except ValueError:
            parsed = "\n".join(data)
        events.append({"event": ev, "data": parsed})
        ev, data = None, []
print(json.dumps(events))
'
}

echo ok > "$STUB_MODE_FILE"
events=$(sse_events "project=demo&version=1.0&source=current-dir")
if grep -qi '^content-type: text/event-stream' "$WORK/sse-headers"; then
    pass "scan-stream responds with Content-Type: text/event-stream"
else
    fail "wrong content type" "$(grep -i '^content-type' "$WORK/sse-headers")"
fi
if echo "$events" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
logs = [e for e in evs if e['event'] == 'log']
dones = [e for e in evs if e['event'] == 'done']
assert logs, 'no log events'
assert len(dones) == 1, 'expected exactly one done, got %d' % len(dones)
d = dones[0]['data']
assert d['ok'] is True, d
assert d['id'] == 'demo_1.0', d['id']
assert d['mode'] == 'SOURCE', d['mode']
assert any(r['name'] == 'demo_1.0_bom.json' for r in d['results']), d['results']
assert d['sbom'] and d['sbom'].get('components') == 2, d.get('sbom')
assert d['scanConfig']['source'] == 'current-dir', d['scanConfig']
# Not an AI scan: the key is there (the frontend reads it) and empty.
assert 'spdx3' in d and d['spdx3'] is None, d.get('spdx3')
assert evs[-1]['event'] == 'done', 'done is not the terminal event'
"; then
    pass "happy path: log events then a single terminal done (ok, id, results, sbom, scanConfig)"
else
    fail "happy-path SSE contract violated" "$events"
fi
[ -f "$OUT2/demo_1.0/.scanmeta.json" ] && pass "scan writes the .scanmeta.json sidecar into the run folder" || fail "missing .scanmeta.json sidecar"

echo progress > "$STUB_MODE_FILE"
# An older frontend may still send includeOsv=true: accepted and ignored. The
# retired firmware CVE-DB marker is no longer turned into a progress event.
events=$(sse_events "project=prog&version=1.0&source=current-dir&includeOsv=true")
if echo "$events" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
assert not [e for e in evs if e['event'] == 'progress'], 'unexpected progress event'
assert any('firmware-cvedb-progress' in str(e['data']) for e in evs if e['event'] == 'log'), \
    'the old marker should pass through as a plain log line'
done = [e for e in evs if e['event'] == 'done']
assert len(done) == 1 and done[0]['data']['ok'] is True, done
assert 'includeOsv' not in (done[0]['data'].get('scanConfig') or {}), done[0]['data'].get('scanConfig')
"; then
    pass "includeOsv is accepted and ignored; the old cvedb marker is a plain log line"
else
    fail "retired includeOsv / cvedb marker handling is wrong" "$events"
fi

# Go reachability: the scan form's opt-in toggle becomes REACHABILITY=true,
# turns the security report on (as --reachability does) and is recorded for a
# re-scan. Without it, REACHABILITY is an explicit false.
rm -f "$WORK/stub-env"
events=$(sse_events "project=rch&version=1.0&source=current-dir&security=false&reachability=true")
if grep -qx 'REACHABILITY=true' "$WORK/stub-env" && grep -qx 'GENERATE_SECURITY=true' "$WORK/stub-env" \
   && echo "$events" | python3 -c "
import sys, json
d = [e for e in json.load(sys.stdin) if e['event'] == 'done'][0]['data']
assert d['scanConfig']['reachability'] is True, d['scanConfig']
"; then
    pass "reachability=true reaches the scanner as REACHABILITY=true with the security report on, and is recorded"
else
    fail "reachability toggle not forwarded" "$(cat "$WORK/stub-env" 2>/dev/null)"
fi
rm -f "$WORK/stub-env"
sse_events "project=rch0&version=1.0&source=current-dir&security=false" >/dev/null
grep -qx 'REACHABILITY=false' "$WORK/stub-env" && grep -qx 'GENERATE_SECURITY=false' "$WORK/stub-env" \
    && pass "without the toggle REACHABILITY=false and the security choice is kept" \
    || fail "reachability default" "$(cat "$WORK/stub-env" 2>/dev/null)"

echo deepcve-progress > "$STUB_MODE_FILE"
events=$(sse_events "project=deepprog&version=1.0&source=current-dir")
if echo "$events" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
progs = [e for e in evs if e['event'] == 'progress']
assert len(progs) == 1, 'expected one progress event, got %d' % len(progs)
assert progs[0]['data'] == {'phase': 'deepcve', 'percent': 55}, progs[0]['data']
assert not any('deep-cve-progress' in str(e['data']) for e in evs if e['event'] == 'log'), \
    'progress marker leaked into log events'
"; then
    pass "deep-cve progress marker becomes a progress event on its own phase (not duplicated as log)"
else
    fail "deep-cve progress event contract violated" "$events"
fi

echo fail > "$STUB_MODE_FILE"
events=$(sse_events "project=bad&version=1.0&source=current-dir")
if echo "$events" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
dones = [e for e in evs if e['event'] == 'done']
assert len(dones) == 1 and dones[0]['data']['ok'] is False, evs
# No [ERROR]-marked line at all: nothing to show beyond the generic fallback
# the frontend already falls back to (run.failedBody) when this is null.
assert dones[0]['data'].get('errorMessage') is None, evs
"; then
    pass "scanner exit 1 ends the stream with done ok:false"
else
    fail "failed scan did not report done ok:false" "$events"
fi

# The scan's own Android check (the only one when the server does not read
# the tree, with the build broker): the same structured answer as the check
# before the scan, made from the scan's line. An image the server would not
# build under that name gives no such answer.
echo android-missing > "$STUB_MODE_FILE"
events=$(sse_events "project=andscan&version=1.0&source=current-dir")
echo android-other > "$STUB_MODE_FILE"
events2=$(sse_events "project=andscan2&version=1.0&source=current-dir")
if python3 - "$events" "$events2" <<'PY'
import sys, json
evs, evs2 = json.loads(sys.argv[1]), json.loads(sys.argv[2])
errs = [e["data"] for e in evs if e["event"] == "error"]
assert len(errs) == 1, evs
e = errs[0]
assert e["key"] == "androidSdkImageMissing" and e["code"] == "ANDROID_SDK_IMAGE_MISSING" and e["api"] == 34, e
assert e["image"] == "bomlens-android-sdk34:latest" and "consentRequired" in e and "termsUrl" in e, e
d = [x for x in evs if x["event"] == "done"][0]["data"]
assert d["ok"] is False and d["code"] == "ANDROID_SDK_IMAGE_MISSING" and d["errorMessage"] is None, d
assert not [x for x in evs2 if x["event"] == "error"], evs2
PY
then
    pass "a scan that stops for a missing Android SDK image gets the same structured answer as the check before the scan"
else
    fail "the scan's own Android check was not answered like the check before the scan" "$events"
fi

# The project name and version are reduced once, before the scan starts, to
# what reaches a scan container, so a scan here, in a sibling or through the
# build broker sees the same value and names its files the same way. An
# ordinary name is unchanged.
echo ok > "$STUB_MODE_FILE"
_pq() { python3 -c 'import sys, urllib.parse; print(urllib.parse.urlencode({"project": sys.argv[1], "version": sys.argv[2], "source": "current-dir"}))' "$@"; }
events=$(sse_events "$(_pq 'we#ird!na[me"x' '1.0#b')")
# Over 256 characters: the rest is cut (here the b after 300 spaces, so the
# name is "a"; a file name over the system's limit fails as before).
events2=$(sse_events "$(_pq "a$(printf ' %.0s' $(seq 1 300))b" '1.0')")
events3=$(sse_events "$(_pq "SK App (beta), Co.-1" '2.0+rc1')")
events4=$(sse_events "$(_pq 'a#b' '1.0')")
_exists=$(curl -s "$BASE2/scan-exists?$(_pq 'a#b' '1.0')")
if python3 - "$events" "$events2" "$events3" "$events4" "$_exists" <<'PY'
import sys, json
evs, evs2, evs3, evs4 = (json.loads(a) for a in sys.argv[1:5])
ex = json.loads(sys.argv[5])
def logs(e):
    return [x["data"] for x in e if x["event"] == "log" and isinstance(x["data"], str)]
def done(e):
    return [x["data"] for x in e if x["event"] == "done"][0]
assert "[stub] scanning weirdnamex 1.0b (mode=ok)" in logs(evs), logs(evs)
assert done(evs)["ok"] is True and done(evs)["id"].startswith("weirdnamex_1.0b"), done(evs)
assert "[stub] scanning a 1.0 (mode=ok)" in logs(evs2) and done(evs2)["id"].startswith("a_1.0"), (logs(evs2), done(evs2)["id"])
assert "[stub] scanning SK App (beta), Co.-1 2.0+rc1 (mode=ok)" in logs(evs3), logs(evs3)
assert done(evs3)["ok"] is True and done(evs3)["id"].startswith("SK_App_beta_Co.-1_2.0_rc1"), done(evs3)
# The form's "replace the earlier scan?" check looks at the folder the scan wrote.
assert done(evs4)["id"] == "ab_1.0" and ex == {"exists": True, "id": "ab_1.0", "running": False}, (done(evs4)["id"], ex)
PY
then
    pass "the project name and version are reduced once before the scan (the characters a scan container drops, 256 characters), an ordinary name is unchanged, and /scan-exists names the folder the scan writes"
else
    fail "the project name and version were not reduced once before the scan" "$events"
fi

# Mirrors #109's Node fallback quality gate: an explanation block, then a
# separate one-line block right before exit. Both must reach errorMessage in
# order, not just the last ("see above") line.
echo error-block > "$STUB_MODE_FILE"
events=$(sse_events "project=errblock&version=1.0&source=current-dir")
if echo "$events" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
dones = [e for e in evs if e['event'] == 'done']
assert len(dones) == 1 and dones[0]['data']['ok'] is False, evs
msg = dones[0]['data'].get('errorMessage')
assert msg is not None, evs
assert 'dependency resolver failed' in msg, msg
assert 'Commit a lockfile' in msg, msg
assert msg.endswith('fallback SBOM discarded (see above).'), msg
# No sse('error') was sent for this run (a plain exit 1, no rc==-1/exception
# path), so errorMessage is the only place this reached the client.
assert not [e for e in evs if e['event'] == 'error'], evs
"; then
    pass "a multi-block scanner failure reaches errorMessage in order, not just the last block"
else
    fail "multi-block [ERROR] capture did not reach errorMessage as expected" "$events"
fi

# The real merged wording (#109, docker/lib/source-detect.sh's
# apply_node_fallback_quality_gate), not a stand-in: guards against the stub
# above drifting stale if that file's message ever changes without this test
# changing too.
if grep -qF "The dependency resolver failed and the fallback scan found none of the project's declared dependencies (direct-deps-only manifest reading)" \
    "$ROOT_DIR/docker/lib/source-detect.sh" \
    && grep -qF "Commit a lockfile (package-lock.json, npm-shrinkwrap.json, yarn.lock or pnpm-lock.yaml)" \
        "$ROOT_DIR/docker/lib/source-detect.sh"; then
    pass "the stub's real-wording case still matches docker/lib/source-detect.sh verbatim"
else
    fail "docker/lib/source-detect.sh's Node fallback quality gate wording changed; update the error-block-real stub and this test to match"
fi
echo error-block-real > "$STUB_MODE_FILE"
events=$(sse_events "project=errblockreal&version=1.0&source=current-dir")
if echo "$events" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
dones = [e for e in evs if e['event'] == 'done']
assert len(dones) == 1 and dones[0]['data']['ok'] is False, evs
msg = dones[0]['data'].get('errorMessage')
assert msg is not None, evs
assert len(msg) == 500, len(msg)
assert msg.startswith('...'), msg
# The real block is 687 chars raw, so the cap cuts into the first (diagnostic)
# sentence -- both actionable guidance sentences, at the tail, must survive
# in full: that's what a reader actually needs to act on.
assert msg.endswith(
    \"or run 'npm install'/'pnpm install' once so a resolvable lockfile is present, then re-scan.\n\"
    \"Or scan from an environment where cdxgen itself can run (Docker access for the web UI's source scan; \"
    \"a working docker.sock for the CLI's transitive resolution) instead of relying on this direct-deps-only fallback.\"
), msg
"; then
    pass "the real #109 Node-fallback message is captured and the 500-char cap keeps both guidance sentences intact"
else
    fail "the real #109 Node-fallback message was not captured as expected" "$events"
fi

# A raw upstream HTTP response body (as printed on the TRUSCA/Dependency-Track
# upload failure paths) must never reach the client, regardless of indentation.
echo error-response-leak > "$STUB_MODE_FILE"
events=$(sse_events "project=respleak&version=1.0&source=current-dir")
if echo "$events" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
dones = [e for e in evs if e['event'] == 'done']
assert len(dones) == 1 and dones[0]['data']['ok'] is False, evs
msg = dones[0]['data'].get('errorMessage')
# The raw line still streams to the live log as always (unchanged, pre-existing
# behavior); only errorMessage -- the new field a card would show prominently
# -- must never carry the response body.
assert msg == '[ERROR] TRUSCA ingest failed (HTTP 500)', msg
assert 'do-not-leak-me' not in msg, msg
assert any(str(e['data']).startswith('Response:') for e in evs if e['event'] == 'log'), \
    'expected the Response: line itself to still stream to the live log'
"; then
    pass "a raw Response: body line never reaches errorMessage, only the [ERROR] line above it"
else
    fail "a Response: line leaked into errorMessage" "$events"
fi

# An image failure reaches errorMessage as one plain sentence, not the raw
# provider listing; the listing stays in the log events.
echo error-image-denied > "$STUB_MODE_FILE"
events=$(sse_events "project=imgdeny&version=1.0&source=current-dir")
if echo "$events" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
dones = [e for e in evs if e['event'] == 'done']
msg = dones[0]['data'].get('errorMessage')
assert msg.startswith('Could not read the image acme/app:1.0: access was denied.'), msg
assert 'does not exist' in msg and 'needs a login' in msg, msg
assert '***' not in msg and 'podman' not in msg and '\n' not in msg, msg
assert any('podman: unavailable' in str(e['data']) for e in evs if e['event'] == 'log'), 'raw listing missing from the log'
"; then
    pass "an image failure becomes one plain sentence naming both causes, with the raw text only in the log"
else
    fail "image failure errorMessage not summarised" "$events"
fi

echo "== /diagnostics: the Report-a-problem summary carries an allowlist only =="
# The summary is what a user pastes into a public issue. Whatever the scan
# logged (paths with a user name, tokens, credentials in a URL, the scanned
# path itself) must not be in it, on a failed scan and on a successful one.
echo diag-leak > "$STUB_MODE_FILE"
events=$(sse_events "project=diagproj&version=9.9&source=rootfs-dir&target=$PLAINROOT&token=")
diag_id=$(echo "$events" | python3 -c "
import sys, json
d = [e for e in json.load(sys.stdin) if e['event'] == 'done'][0]['data']
assert d['ok'] is False, d
print(d['id'])")
diag_fail=$(curl -fsS "$BASE2/diagnostics?id=$diag_id" 2>/dev/null)
if echo "$diag_fail" | PLAINROOT="$PLAINROOT" python3 -c "
import sys, json, os
t = json.load(sys.stdin)['text']
assert t.startswith('BomLens diagnostics'), t
for want in ('app version:', 'scanner image:', 'container engine:', 'mode: ROOTFS',
             'options:', 'outcome: failed', 'stages:', 'warnings: 7', 'error:'):
    assert want in t, (want, t)
for banned in ('alice', 'bob', 'carol', 'abcdef1234567890', 'pa55w0rd', 's3cr3ttoken',
               'zzzzzzzz', 'diagproj', os.environ['PLAINROOT'], 'Bearer a',
               'opaquevalue', 'ghp_AbCd', 'hunter2', '/host/plainroot'):
    assert banned not in t, (banned, t)
assert '/Users/***/secretproj/pom.xml' in t and '/home/***/work' in t, t
assert 'Users' + chr(92) + '***' in t, t
assert 'sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef' in t, t
"; then
    pass "/diagnostics on a failed scan lists the allowlisted fields and none of the leaked user names, tokens, credentials, scanned path or project name"
else
    fail "/diagnostics leaked or omitted fields on a failed scan" "$diag_fail"
fi

# The live log (and so the copy-log button) is masked the same way, but keeps
# digests: same stub run, log events.
if echo "$events" | python3 -c "
import sys, json
logs = [str(e['data']) for e in json.load(sys.stdin) if e['event'] == 'log']
joined = '\n'.join(logs)
for banned in ('ghp_AbCd', 'hunter2', 'pa55w0rd', 's3cr3ttoken', 'opaquevalue', 'abcdef1234567890abcdef1234567890'):
    assert banned not in joined, (banned, joined)
assert 'sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef' in joined, joined
"; then
    pass "streamed log lines are credential-masked and keep image digests"
else
    fail "streamed log lines leaked a credential or lost a digest" "$events"
fi

# A failure the server classifies itself (fail(): here an unknown input type)
# must still land in the summary, with the reason and a bounded, allowlisted
# input kind, not the request's raw value.
events=$(sse_events "project=diagfail&version=1.0&source=bogus-kind-that-is-far-too-long-to-echo-back-in-a-summary-line")
fail_id=$(echo "$events" | python3 -c "
import sys, json
d = [e for e in json.load(sys.stdin) if e['event'] == 'done'][0]['data']
assert d['ok'] is False, d
print(d['id'])")
if curl -fsS "$BASE2/diagnostics?id=$fail_id" | python3 -c "
import sys, json
t = json.load(sys.stdin)['text']
assert 'outcome: failed' in t and 'input: other' in t, t
assert 'error:' in t and 'unknown input type: bogus-kind' in t, t
assert 'far-too-long-to-echo-back-in-a-summary-line' not in t, t
"; then
    pass "a server-classified failure (unknown input type) is in the summary with its reason, and the request's source value is not echoed back"
else
    fail "/diagnostics for a fail() path lacks the reason or echoes the source value"
fi

echo ok > "$STUB_MODE_FILE"
events=$(sse_events "project=diagok&version=1.0&source=rootfs-dir&target=$PLAINROOT")
ok_id=$(echo "$events" | python3 -c "
import sys, json
d = [e for e in json.load(sys.stdin) if e['event'] == 'done'][0]['data']
# scanConfig in the done payload carries settings only, not the recorded outcome.
assert not ({'mode', 'ok', 'errorMessage'} & set(d['scanConfig'])), d['scanConfig']
print(d['id'])")
if curl -fsS "$BASE2/scan?id=$ok_id" | python3 -c "
import sys, json
c = json.load(sys.stdin)['scanConfig']
assert not ({'mode', 'ok', 'errorMessage'} & set(c)), c
"; then
    pass "scanConfig (done event and re-opened scan) holds the settings only, not the recorded outcome"
else
    fail "scanConfig carries outcome fields"
fi
if curl -fsS "$BASE2/diagnostics?id=$ok_id" | PLAINROOT="$PLAINROOT" python3 -c "
import sys, json, os
t = json.load(sys.stdin)['text']
assert 'outcome: succeeded' in t and 'sbom generated: 2 components' in t, t
assert 'pipeline steps failed: none' in t and 'artifacts: bom.json' in t, t
assert 'diagok' not in t and os.environ['PLAINROOT'] not in t, t
"; then
    pass "/diagnostics on a successful scan reports the outcome, component count and artifact kinds without the project name or scanned path"
else
    fail "/diagnostics on a successful scan is wrong"
fi

# No id, but the failure text the browser already shows: it is added, masked.
if curl -fsS -G "$BASE2/diagnostics" --data-urlencode "error=Failed to launch scan: /Users/dave/x Bearer topsecretvalue1" | python3 -c "
import sys, json
t = json.load(sys.stdin)['text']
assert 'error:' in t and 'Failed to launch scan' in t, t
assert 'dave' not in t and 'topsecretvalue1' not in t, t
"; then
    pass "/diagnostics without an id adds the on-screen error, masked"
else
    fail "/diagnostics did not add or did not mask the on-screen error"
fi

# No id (a scan that failed before it had a run folder): environment only. A
# malformed id is refused, like every other id-taking endpoint.
if curl -fsS "$BASE2/diagnostics" | python3 -c "
import sys, json
t = json.load(sys.stdin)['text']
assert 'app version:' in t and 'outcome' not in t, t
" && [ "$(curl -s -o /dev/null -w '%{http_code}' "$BASE2/diagnostics?id=../etc")" = "400" ]; then
    pass "/diagnostics without an id returns the environment section only, and a traversal id is refused (400)"
else
    fail "/diagnostics without an id or with a bad id misbehaved"
fi

echo "== credential masks: one check per pattern, digests preserved =="
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import os, sys
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

mask = server._mask_credentials
red = server._redact_diagnostic_text
DIGEST = "sha256:" + "0123456789abcdef" * 4
COMMIT = "0123456789abcdef0123456789abcdef01234567"

# Authorization on a NON-last line, with a value no other mask catches.
out = red("[WARN] Authorization: custom-scheme opaquevalue\n[WARN] second")
assert "opaquevalue" not in out and out.endswith("[WARN] second"), out
# Authorization must not swallow the next line when the value is empty.
assert red("Authorization:\nnext line").endswith("next line")

secrets = {
    "github classic": "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz012345",
    "github oauth": "gho_AbCdEfGhIjKlMnOpQrStUvWxYz012345",
    "github user": "ghu_AbCdEfGhIjKlMnOpQrStUvWxYz012345",
    "github server": "ghs_AbCdEfGhIjKlMnOpQrStUvWxYz012345",
    "github refresh": "ghr_AbCdEfGhIjKlMnOpQrStUvWxYz012345",
    "github fine-grained": "github_pat_11ABCDEFG0abcdefghijklmnop_qrstuvwxyz0123456789",
    "gitlab": "glpat-abcdefghij1234",
    "huggingface": "hf_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
    "slack": "xoxb-1234567890-abcdefghij",
    "aws": "AKIA" + "ABCDEFGHIJKLMNOP",
    "api key": "sk-abcdefghijklmnopqrstuvwxyz0123",
    "npm": "npm_abcdefghijklmnopqrstuvwxyz0123456789",
    "jwt": "eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0.abcdefghijklmnop",
}
for name, tok in secrets.items():
    for form in (tok, "token_" + tok, "using " + tok + " now", "Basic " + tok):
        got = mask("[WARN] " + form)
        assert tok not in got, (name, form, got)

for text, hidden in (
    ("password=hunter2 more", "hunter2"),
    ("db_password: hunter2", "hunter2"),
    ('{"api_key": "hunter2"}', "hunter2"),
    ("secret = hunter2;", "hunter2"),
    ("access-key=hunter2", "hunter2"),
    ("https://hunter2token@example.com/x", "hunter2token"),
    ("https://user:hunter2@example.com/x", "hunter2"),
    ("curl -H 'Authorization: Bearer hunter2'", "hunter2"),
    ("fetch ?token=hunter2&x=1", "hunter2"),
):
    got = mask(text)
    assert hidden not in got and "***" in got, (text, got)

# Not credentials: kept.
assert mask("ssh://git@github.com/o/r.git") == "ssh://git@github.com/o/r.git"
assert DIGEST in mask("pull ghcr.io/o/app@" + DIGEST)
assert DIGEST in server._scrub_error_text("pull ghcr.io/o/app@" + DIGEST)
assert COMMIT in mask("at commit " + COMMIT)
assert "sk-learn" in mask("install sk-learn")
assert "a token was refused" == mask("a token was refused")

# The stricter variant still masks bare hex runs (error cards), except digests.
assert COMMIT not in server._scrub_error_text("hash " + COMMIT)

# Home-directory user names.
assert red("/Users/alice/p") == "/Users/***/p"
assert red("/home/bob/p") == "/home/***/p"
assert red("C:\\Users\\carol\\p") == "C:\\Users\\***\\p"
print("ok")
PY
then
    pass "each credential pattern is masked; digests, commit ids, ssh git@ and ordinary words are kept"
else
    fail "credential mask unit checks failed (see assertion above)"
fi

echo "== opt-in image defaults follow SBOM_SCANNER_IMAGE (docker run -e MODE=UI) =="
# A UI started directly with only SBOM_SCANNER_IMAGE resolves the same sibling
# images as bomlens.sh --ui (optin_image_ref there); each SBOM_*_IMAGE wins.
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import os, subprocess, sys
web = os.path.join(sys.argv[1], "docker", "web")
sys.path.insert(0, web)
for k in ("SBOM_SCANNER_IMAGE", "SBOM_FIRMWARE_IMAGE", "SBOM_AIBOM_IMAGE", "SBOM_DEEP_CVE_IMAGE"):
    os.environ.pop(k, None)
import server
r = server.optin_image_ref
D = "sha256:" + "ab" * 32
cases = [
    ("", "firmware", "ghcr.io/sktelecom/bomlens-firmware:latest"),
    ("", "deep-license", "ghcr.io/sktelecom/bomlens-deep-license:latest"),
    ("ghcr.io/sktelecom/bomlens:1.13.2", "firmware", "ghcr.io/sktelecom/bomlens-firmware:1.13.2"),
    ("ghcr.io/sktelecom/bomlens:1.13.2", "deep-license", "ghcr.io/sktelecom/bomlens-deep-license:1.13.2"),
    ("mirror.example:5000/team/bomlens:1.13.2", "aibom", "mirror.example:5000/team/bomlens-aibom:1.13.2"),
    ("mirror.example:5000/team/bomlens", "deep-cve", "mirror.example:5000/team/bomlens-deep-cve:latest"),
    ("ghcr.io/sktelecom/sbom-generator:1.0", "firmware", "ghcr.io/sktelecom/bomlens-firmware:1.0"),
    ("ghcr.io/sktelecom/sbom-scanner:1.0", "aibom", "ghcr.io/sktelecom/bomlens-aibom:1.0"),
    ("ghcr.io/sktelecom/bomlens-deep-license:1.13.2", "deep-cve", "ghcr.io/sktelecom/bomlens-deep-cve:1.13.2"),
    # A name with no / is resolved on Docker Hub (a local build): earlier defaults.
    ("bomlens:dev", "firmware", "ghcr.io/sktelecom/bomlens-firmware:latest"),
    ("sbom-scanner:local", "aibom", "ghcr.io/sktelecom/bomlens-aibom:latest"),
    ("sbom-scanner:local", "deep-license", "sbom-scanner:local"),
    # A version before 1.13.2 keeps the earlier defaults too.
    ("ghcr.io/sktelecom/bomlens:1.13.1", "firmware", "ghcr.io/sktelecom/bomlens-firmware:latest"),
    ("ghcr.io/sktelecom/bomlens:1.13.1", "deep-license", "ghcr.io/sktelecom/bomlens:1.13.1"),
    ("ghcr.io/sktelecom/bomlens:1.13.2-rc1", "deep-license", "ghcr.io/sktelecom/bomlens:1.13.2-rc1"),
    ("ghcr.io/sktelecom/sbom-scanner:1.9.0", "deep-cve", "ghcr.io/sktelecom/bomlens-deep-cve:latest"),
    ("ghcr.io/sktelecom/bomlens:v1.13.2", "aibom", "ghcr.io/sktelecom/bomlens-aibom:v1.13.2"),
    ("ghcr.io/sktelecom/bomlens:1.13.10", "deep-license", "ghcr.io/sktelecom/bomlens-deep-license:1.13.10"),
    ("ghcr.io/sktelecom/bomlens:main", "deep-cve", "ghcr.io/sktelecom/bomlens-deep-cve:main"),
    ("ghcr.io/sktelecom/bomlens:1.13.2@" + D, "firmware", "ghcr.io/sktelecom/bomlens-firmware:1.13.2"),
    ("ghcr.io/sktelecom/bomlens@" + D, "firmware", "ghcr.io/sktelecom/bomlens-firmware:latest"),
    ("registry.local/my-scanner:2", "firmware", "ghcr.io/sktelecom/bomlens-firmware:latest"),
    ("registry.local/my-scanner:2", "deep-cve", "ghcr.io/sktelecom/bomlens-deep-cve:latest"),
    ("registry.local/my-scanner:2", "deep-license", "registry.local/my-scanner:2"),
]
for scanner, suffix, want in cases:
    got = r(suffix, scanner)
    assert got == want, (scanner, suffix, got, want)
for t in ("1.13.1", "1.9.0", "1.13.2-rc1", "v1.13.1", "0.1.0", "1.12.99"):
    assert server._version_tag_before_1132(t), t
for t in ("1.13.2", "v1.13.2", "1.13.10", "2.0.0", "latest", "main", "sha-abc123", "1.13", "1.13.2-", "1.2.3.4"):
    assert not server._version_tag_before_1132(t), t

# Module-level defaults, as a fresh server process reads them from its env.
def images(env):
    e = {k: v for k, v in os.environ.items() if not k.endswith("_IMAGE")}
    e.update(env)
    out = subprocess.run([sys.executable, "-c",
        "import server; print(server.FIRMWARE_IMAGE); print(server.AIBOM_IMAGE); print(server.DEEP_CVE_IMAGE)"],
        cwd=web, env=e, capture_output=True, text=True, check=True).stdout.split()
    return out
assert images({}) == ["ghcr.io/sktelecom/bomlens-firmware:latest",
                      "ghcr.io/sktelecom/bomlens-aibom:latest",
                      "ghcr.io/sktelecom/bomlens-deep-cve:latest"], images({})
got = images({"SBOM_SCANNER_IMAGE": "mirror.example/bl/bomlens:1.13.2"})
assert got == ["mirror.example/bl/bomlens-firmware:1.13.2",
               "mirror.example/bl/bomlens-aibom:1.13.2",
               "mirror.example/bl/bomlens-deep-cve:1.13.2"], got
got = images({"SBOM_SCANNER_IMAGE": "mirror.example/bl/bomlens:1.13.2",
              "SBOM_FIRMWARE_IMAGE": "other.example/fw:9", "SBOM_AIBOM_IMAGE": ""})
assert got == ["other.example/fw:9",
               "mirror.example/bl/bomlens-aibom:1.13.2",
               "mirror.example/bl/bomlens-deep-cve:1.13.2"], got
print("ok")
PY
then
    pass "opt-in images take the scanner image's path and tag, keep the earlier defaults for short names, other names and versions before 1.13.2, and each SBOM_*_IMAGE wins"
else
    fail "opt-in image defaults do not follow SBOM_SCANNER_IMAGE (see assertion above)"
fi

echo "== diagnostics: custom registry hidden, sources allowlisted, lines capped =="
if SBOM_OUTPUT_DIR="$OUT" SBOM_SCANNER_IMAGE="registry.corp.internal:5000/team/bomlens:1.2.3@sha256:$(printf 'ab%.0s' $(seq 32))" \
    python3 - "$ROOT_DIR" <<'PY'
import os, sys
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
t = server.build_diagnostics(None)
assert "corp.internal" not in t and "team/bomlens" not in t, t
assert "scanner image: <custom image>:1.2.3@sha256:" in t, t
# 1.2.3 is before 1.13.2, so the firmware image keeps the published default.
assert "firmware image: ghcr.io/sktelecom/bomlens-firmware:latest" in t, t
assert server._diag_image("ghcr.io/sktelecom/bomlens:latest", "ghcr.io/sktelecom/bomlens:latest") == "ghcr.io/sktelecom/bomlens:latest"
assert server._diag_image("host:5000/x/y", "z") == "<custom image>"

# A run whose recorded settings hold hostile values.
run = "diaghostile_1"
d = os.path.join(server.OUTPUT_DIR, run); os.makedirs(d, exist_ok=True)
server.write_scanmeta(d, {"source": "x" * 500, "mode": "not a mode!", "conformanceProfile": "p" * 500,
                          "ok": False, "errorMessage": "e" * 5000,
                          "warnings": ["[WARN] " + "w" * 5000]})
t = server.build_diagnostics(run)
assert "input: other" in t and "mode: unknown" in t and "conformance profile" not in t, t
assert max(len(l) for l in t.splitlines()) < 320, max(len(l) for l in t.splitlines())
print("ok")
PY
then
    pass "a custom registry host is hidden, hostile recorded values are not echoed, and long lines are capped"
else
    fail "diagnostics hardening checks failed (see assertion above)"
fi

echo "== diagnostics: engine probe parses tab-separated output and does not cache a failure =="
ENGDIR="$WORK/enginebin"; mkdir -p "$ENGDIR"
cat > "$ENGDIR/docker" <<'STUBDOCKER'
#!/bin/bash
if [ -f "$ENGINE_FAIL_FLAG" ]; then exit 1; fi
printf '27.0.3\tDebian GNU/Linux 12 | (bookworm)\tlinux\taarch64\n'
STUBDOCKER
chmod +x "$ENGDIR/docker"; : > "$WORK/engine.sock"; : > "$WORK/engine-fail"
if PATH="$ENGDIR:$PATH" SBOM_DOCKER_SOCK="$WORK/engine.sock" ENGINE_FAIL_FLAG="$WORK/engine-fail" \
    SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" "$WORK/engine-fail" <<'PY'
import os, sys
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
assert server._diag_engine() == "engine did not answer", server._diag_engine()
os.remove(sys.argv[2])           # the engine recovers: the failure was not cached
got = server._diag_engine()
assert got == "server 27.0.3, Debian GNU/Linux 12 | (bookworm) (linux/aarch64)", got
print("ok")
PY
then
    pass "the engine probe survives a | in the OS name and a transient failure is not cached"
else
    fail "engine probe parsing or caching is wrong (see assertion above)"
fi

echo "== _scrub_error_text: credential/token-shaped text is masked before display =="
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import os, sys
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

scrub = server._scrub_error_text
assert "hunter2" not in scrub("Upload to https://user:hunter2@example.com/api failed")
assert "***@example.com" in scrub("Upload to https://user:hunter2@example.com/api failed")
assert "abcdef1234567890abcdef1234567890" not in scrub(
    "Authorization: Bearer abcdef1234567890abcdef1234567890")
assert "dXNlcjpwYXNz" not in scrub("curl: Authorization: Basic dXNlcjpwYXNz")
assert "deadbeefdeadbeefdeadbeef" not in scrub("curl failed: token=deadbeefdeadbeefdeadbeef1234")
assert "0123456789abcdef0123456789abcdef01234567" not in scrub(
    "hash mismatch: 0123456789abcdef0123456789abcdef01234567")
assert "QWxhZGRpbjpvcGVuIHNlc2FtZQ==QWxhZGRpbjpvcGVuIHNlc2FtZQ==" not in scrub(
    "blob: QWxhZGRpbjpvcGVuIHNlc2FtZQ==QWxhZGRpbjpvcGVuIHNlc2FtZQ==")
# Ordinary text with no credential-shaped substring survives untouched.
assert scrub("[ERROR] TARGET_FILE not found: /src/demo.zip") == "[ERROR] TARGET_FILE not found: /src/demo.zip"
print("ok")
PY
then
    pass "URL userinfo, Authorization/Bearer, token=, hex and base64 blobs are all masked"
else
    fail "_scrub_error_text let a credential/token-shaped substring through"
fi

echo "== _ScanErrorTracker: block grouping, dedup and the 500-char cap =="
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import os, sys
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

# A repeated identical block (e.g. a retried step logging the same [ERROR]
# twice) is kept only once, not duplicated.
t = server._ScanErrorTracker()
t.feed("[ERROR] source dir not found: /src")
t.feed("[ERROR] source dir not found: /src")
assert t.result() == "[ERROR] source dir not found: /src", t.result()

# An [ERROR] block still open at end-of-stream (no trailing blank/marker line)
# is still captured.
t2 = server._ScanErrorTracker()
t2.feed("[ERROR] top")
t2.feed("        continues here")
assert t2.result() == "[ERROR] top\ncontinues here", t2.result()

# Over the 500-char cap: the front is cut, not the end, with a leading "...".
t3 = server._ScanErrorTracker()
t3.feed("[ERROR] " + ("lorem ipsum dolor sit amet " * 30))
res = t3.result()
assert len(res) == 500, len(res)
assert res.startswith("..."), res
assert res.endswith("lorem ipsum dolor sit amet"), res
print("ok")
PY
then
    pass "the tracker dedupes identical blocks, flushes an unterminated block, and caps at 500 chars from the front"
else
    fail "_ScanErrorTracker grouping/dedup/cap behavior regressed"
fi

echo ok > "$STUB_MODE_FILE"
code=$(curl -s -o "$WORK/sse-400" -w '%{http_code}' "$BASE2/scan-stream?version=1.0")
if [ "$code" = "400" ] && python3 -c "import json,sys; json.load(open(sys.argv[1]))" "$WORK/sse-400" 2>/dev/null; then
    pass "missing project is rejected pre-stream with HTTP 400 JSON"
else
    fail "missing project returned $code (expected 400 JSON)"
fi

events=$(sse_events "project=nodocker&version=1.0&source=docker-image&target=alpine:latest")
if echo "$events" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
errs = [e for e in evs if e['event'] == 'error']
dones = [e for e in evs if e['event'] == 'done']
assert errs and 'Docker socket' in errs[0]['data']['detail'], evs
assert len(dones) == 1, evs
d = dones[0]['data']
assert d['ok'] is False and d['sbom'] is None and isinstance(d['results'], list), d
"; then
    pass "docker-image without a socket fails in-stream (error + done ok:false shape)"
else
    fail "socketless docker-image error contract violated" "$events"
fi

events=$(sse_events "project=weird&version=1.0&source=carrier-pigeon")
if echo "$events" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
assert any(e['event'] == 'error' and 'unknown input type' in e['data']['detail'] for e in evs), evs
assert [e for e in evs if e['event'] == 'done'][0]['data']['ok'] is False
"; then
    pass "unknown source is rejected in-stream"
else
    fail "unknown source contract violated" "$events"
fi

events=$(sse_events "project=gitfail&version=1.0&source=git-url&target=file:///nonexistent-repo-path")
if echo "$events" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
assert any(e['event'] == 'error' and 'git clone failed' in e['data']['detail'] for e in evs), evs
assert [e for e in evs if e['event'] == 'done'][0]['data']['ok'] is False
"; then
    pass "failed git clone reports error + done ok:false"
else
    fail "git clone failure contract violated" "$events"
fi

# A git URL scan can name a branch, tag or commit (git_ref). The ref reaches
# git as the argument of --branch, so a value that could pass as an option or a
# path escape is refused, and a ref the repository does not have fails the clone.
GITREPO="$WORK/gitref-repo"
git init -q "$GITREPO" && git -C "$GITREPO" -c user.email=t@t -c user.name=t commit -q --allow-empty -m one \
    && git -C "$GITREPO" tag v1 && git -C "$GITREPO" -c user.email=t@t -c user.name=t commit -q --allow-empty -m two
code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE2/scan-stream?project=gr&version=1.0&source=git-url&target=file://$GITREPO&git_ref=--upload-pack%3Dx")
[ "$code" = "400" ] && pass "a git_ref that starts with a dash is refused before the stream starts" \
    || fail "git_ref starting with a dash was not refused" "HTTP $code"
events=$(sse_events "project=gr&version=1.0&source=git-url&target=file://$GITREPO&git_ref=no-such-ref")
if echo "$events" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
assert any(e['event'] == 'error' and 'git clone failed' in e['data']['detail'] for e in evs), evs
"; then
    pass "a git_ref the repository does not have fails the clone"
else
    fail "unknown git_ref did not fail the clone" "$events"
fi
events=$(sse_events "project=gr&version=1.0&source=git-url&target=file://$GITREPO&git_ref=v1")
if echo "$events" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
logs = [e['data'] for e in evs if e['event'] == 'log']
assert any('(ref: v1)' in str(l) for l in logs), logs
assert not any(e['event'] == 'error' and 'git clone failed' in str(e['data']) for e in evs), evs
"; then
    pass "a tag as git_ref clones and is named in the log"
else
    fail "tag git_ref contract violated" "$events"
fi

events=$(sse_events "project=gr&version=1.0&source=git-url&target=file://$GITREPO&git_ref=$(git -C "$GITREPO" rev-parse v1)")
if echo "$events" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
logs = [str(e['data']) for e in evs if e['event'] == 'log']
assert any('retrying as a full clone' in l for l in logs), logs
assert not any(e['event'] == 'error' and 'git clone failed' in str(e['data']) for e in evs), evs
"; then
    pass "a commit id as git_ref falls back to a full clone and checks it out"
else
    fail "commit git_ref contract violated" "$events"
fi

# A repository whose only entry is a link out of the clone is refused, the same
# as such a link in an archive: the link would be the scan folder. A link out
# of it beside real files is named in a warning and the scan goes on.
if ! command -v git >/dev/null 2>&1; then
    echo "  SKIP: git not available for the repository link cases"
else
    GITLINK="$WORK/gitlink-repo" GITSIDE="$WORK/gitside-repo"
    _gcommit() { git -C "$1" -c user.email=t@t -c user.name=t -c commit.gpgsign=false commit -q -m "$2"; }
    if ! { git init -q "$GITLINK" && ln -s /etc "$GITLINK/x" && git -C "$GITLINK" add x && _gcommit "$GITLINK" link \
           && git init -q "$GITSIDE" && printf '# side\n' > "$GITSIDE/README.md" && ln -s /etc/app/conf "$GITSIDE/config" \
           && git -C "$GITSIDE" add README.md config && _gcommit "$GITSIDE" side; } >/dev/null 2>&1; then
        echo "  SKIP: could not create the test repositories for the repository link cases"
    else
        events=$(sse_events "project=gl&version=1.0&source=git-url&target=file://$GITLINK")
        if echo "$events" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
errs = [e for e in evs if e['event'] == 'error']
assert errs and 'unsafe link in repository: x' in errs[0]['data']['detail'], evs
assert [e for e in evs if e['event'] == 'done'][0]['data']['ok'] is False
"; then
            pass "a git clone whose only entry is a link out of it is refused"
        else
            fail "git clone sole top-level link contract violated" "$events"
        fi
        events=$(sse_events "project=gs&version=1.0&source=git-url&target=file://$GITSIDE")
        if echo "$events" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
assert not any(e['event'] == 'error' and 'unsafe link' in str(e['data']) for e in evs), evs
logs = [str(e['data']) for e in evs if e['event'] == 'log']
assert sum('links that lead out of it' in l and 'config' in l for l in logs) == 1, logs
assert [e for e in evs if e['event'] == 'done'], evs
"; then
            pass "a git clone with a link out of it beside real files is scanned, with one warning naming the link"
        else
            fail "git clone harmless top-level link contract violated" "$events"
        fi
    fi
fi

# A source scan can leave paths out (exclude, one per line). A path that could
# leave the scanned folder is refused before the stream starts; a path that
# exists is deleted from the clone and counted, one that does not is reported.
EXREPO="$WORK/exclude-repo"
git init -q "$EXREPO" && mkdir -p "$EXREPO/vendor/legacy" "$EXREPO/src" && echo x > "$EXREPO/vendor/legacy/f" && echo y > "$EXREPO/src/m" \
    && git -C "$EXREPO" add -A && git -C "$EXREPO" -c user.email=t@t -c user.name=t commit -q -m one
for bad in "..%2Fetc" "%2Fetc%2Fpasswd" "a%2F..%2Fb" "vendor%2F*"; do
    code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE2/scan-stream?project=ex&version=1.0&source=git-url&target=file://$EXREPO&exclude=$bad")
    [ "$code" = "400" ] && pass "exclude $bad is refused before the stream starts" \
        || fail "exclude $bad was not refused" "HTTP $code"
done
events=$(sse_events "project=ex&version=1.0&source=git-url&target=file://$EXREPO&exclude=vendor%2Flegacy%0Anope")
if echo "$events" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
logs = [str(e['data']) for e in evs if e['event'] == 'log']
assert any('Excluded 1 path(s)' in l for l in logs), logs
assert any('not found, ignored: nope' in l for l in logs), logs
"; then
    pass "an exclude path is deleted from the clone; a missing one is reported"
else
    fail "exclude contract violated" "$events"
fi

echo "== zip-upload: hostile archives are rejected before extraction (zip-slip / tar traversal / tar symlink) =="
# safe_extract_zip() and the zip-upload tar branch (server.py) are the only
# things standing between an uploaded archive and the filesystem outside the
# scan's own extraction directory. Exercise all three guards end to end
# through the real upload + scan-stream endpoints, not just the function in
# isolation, so a regression in the wiring (not just the check itself) fails
# a test.
python3 - "$WORK/slip.zip" <<'ZIPSLIP'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as z:
    z.writestr("../../../../tmp/evil-zip-slip.txt", "pwned")
ZIPSLIP
ztoken=$(curl -fsS -F "kind=zip" -F "file=@$WORK/slip.zip" "$BASE2/upload?kind=zip" 2>/dev/null \
         | python3 -c "import sys,json;print(json.load(sys.stdin).get('token',''))" 2>/dev/null)
events=$(sse_events "project=zipslip&version=1.0&source=zip-upload&token=$ztoken")
if echo "$events" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
errs = [e for e in evs if e['event'] == 'error']
assert errs and 'unsafe path in archive' in errs[0]['data']['detail'], evs
assert [e for e in evs if e['event'] == 'done'][0]['data']['ok'] is False
"; then
    pass "zip-slip member (../../../../tmp/...) is rejected, not extracted"
else
    fail "zip-slip contract violated" "$events"
fi
[ -e /tmp/evil-zip-slip.txt ] && fail "zip-slip actually wrote outside the extraction dir" || pass "zip-slip left no file outside the extraction dir"
rm -f /tmp/evil-zip-slip.txt

python3 - "$WORK/slip.tar" <<'TARSLIP'
import sys, tarfile, io
with tarfile.open(sys.argv[1], "w") as t:
    data = b"pwned"
    info = tarfile.TarInfo(name="../evil-tar-slip.txt")
    info.size = len(data)
    t.addfile(info, io.BytesIO(data))
TARSLIP
ttoken=$(curl -fsS -F "kind=zip" -F "file=@$WORK/slip.tar" "$BASE2/upload?kind=zip" 2>/dev/null \
         | python3 -c "import sys,json;print(json.load(sys.stdin).get('token',''))" 2>/dev/null)
events=$(sse_events "project=tarslip&version=1.0&source=zip-upload&token=$ttoken")
if echo "$events" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
errs = [e for e in evs if e['event'] == 'error']
assert errs and 'unsafe path in archive' in errs[0]['data']['detail'], evs
assert [e for e in evs if e['event'] == 'done'][0]['data']['ok'] is False
"; then
    pass "tar member (../evil-tar-slip.txt) is rejected, not extracted"
else
    fail "tar path-traversal contract violated" "$events"
fi

python3 - "$WORK/symlink.tar" <<'TARSYM'
import sys, tarfile
with tarfile.open(sys.argv[1], "w") as t:
    link = tarfile.TarInfo(name="escape")
    link.type = tarfile.SYMTYPE
    link.linkname = "/etc"
    t.addfile(link)
TARSYM
stoken=$(curl -fsS -F "kind=zip" -F "file=@$WORK/symlink.tar" "$BASE2/upload?kind=zip" 2>/dev/null \
         | python3 -c "import sys,json;print(json.load(sys.stdin).get('token',''))" 2>/dev/null)
events=$(sse_events "project=tarsym&version=1.0&source=zip-upload&token=$stoken")
if echo "$events" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
errs = [e for e in evs if e['event'] == 'error']
assert errs and 'unsafe link in archive' in errs[0]['data']['detail'], evs
assert [e for e in evs if e['event'] == 'done'][0]['data']['ok'] is False
"; then
    pass "tar symlink member pointing outside the archive is rejected"
else
    fail "tar symlink contract violated" "$events"
fi

# A FIFO member: tar makes it, and the check of the extracted tree refuses it.
python3 - "$WORK/fifo.tar" <<'TARFIFO'
import io, sys, tarfile
with tarfile.open(sys.argv[1], "w") as t:
    data = b"{}"
    info = tarfile.TarInfo(name="proj/package.json"); info.size = len(data)
    t.addfile(info, io.BytesIO(data))
    fifo = tarfile.TarInfo(name="proj/pipe"); fifo.type = tarfile.FIFOTYPE
    t.addfile(fifo)
TARFIFO
ftoken=$(curl -fsS -F "kind=zip" -F "file=@$WORK/fifo.tar" "$BASE2/upload?kind=zip" 2>/dev/null \
         | python3 -c "import sys,json;print(json.load(sys.stdin).get('token',''))" 2>/dev/null)
events=$(sse_events "project=tarfifo&version=1.0&source=zip-upload&token=$ftoken")
if echo "$events" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
errs = [e for e in evs if e['event'] == 'error']
assert errs and 'unsafe entry in archive: proj/pipe' in errs[0]['data']['detail'], evs
assert [e for e in evs if e['event'] == 'done'][0]['data']['ok'] is False
"; then
    pass "a tar FIFO member is refused after extraction"
else
    fail "tar FIFO member was not refused" "$events"
fi

# A hard link member whose target climbs out: tar lists it as "link to".
python3 - "$WORK/hardlink.tar" <<'TARHL'
import io, sys, tarfile
with tarfile.open(sys.argv[1], "w") as t:
    data = b"{}"
    info = tarfile.TarInfo(name="proj/package.json"); info.size = len(data)
    t.addfile(info, io.BytesIO(data))
    hl = tarfile.TarInfo(name="proj/hl"); hl.type = tarfile.LNKTYPE; hl.linkname = "../../etc/passwd"
    t.addfile(hl)
TARHL
htoken=$(curl -fsS -F "kind=zip" -F "file=@$WORK/hardlink.tar" "$BASE2/upload?kind=zip" 2>/dev/null \
         | python3 -c "import sys,json;print(json.load(sys.stdin).get('token',''))" 2>/dev/null)
events=$(sse_events "project=tarhl&version=1.0&source=zip-upload&token=$htoken")
if echo "$events" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
errs = [e for e in evs if e['event'] == 'error']
assert errs and errs[0]['data']['detail'] == 'unsafe link in archive', evs
assert [e for e in evs if e['event'] == 'done'][0]['data']['ok'] is False
"; then
    pass "a tar hard link member whose target has a .. part is refused"
else
    fail "tar hard link member was not refused" "$events"
fi

# The check of a prepared tree clears set-user-ID and set-group-ID bits (tar
# keeps them when it runs as root, so they cannot be made here through tar).
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" "$WORK/suidtree" <<'PY'
import os, stat, sys
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
root = sys.argv[2]
os.makedirs(os.path.join(root, "bin"))
f = os.path.join(root, "bin", "tool")
open(f, "w").write("x")
os.chmod(f, 0o6755)
assert server.unsafe_prepared_entry(root, links_allowed=False) is None
assert stat.S_IMODE(os.stat(f).st_mode) == 0o755, oct(os.stat(f).st_mode)
PY
then
    pass "a set-user-ID file in a prepared tree keeps its content, not the bit"
else
    fail "the set-user-ID bit of a prepared file was kept"
fi

# The server runs with BOMLENS_REATTACH_GRACE=2: a scan no tab follows is
# stopped about two seconds after the last one closed, so the waits below
# include that grace.
echo hang > "$STUB_MODE_FILE"
rm -f "$STUB_HEARTBEAT"
curl -sN --max-time 2 "$BASE2/scan-stream?project=cancel&version=1.0&source=current-dir" >/dev/null 2>&1 || true
sleep 5
hb1=$(wc -c < "$STUB_HEARTBEAT" 2>/dev/null || echo 0)
sleep 1.5
hb2=$(wc -c < "$STUB_HEARTBEAT" 2>/dev/null || echo 0)
if [ "$hb1" -gt 0 ] && [ "$hb1" = "$hb2" ]; then
    pass "client disconnect terminates the running scan (heartbeat stopped)"
else
    fail "scan kept running after client disconnect" "heartbeat $hb1 -> $hb2"
fi

# A running scan is listed for another tab, read-only, and gone once it ends.
echo hang > "$STUB_MODE_FILE"
curl -sN --max-time 2.5 "$BASE2/scan-stream?project=runlist&version=2.0&source=current-dir" >/dev/null 2>&1 &
RUNLIST_PID=$!
sleep 1
running=$(curl -fsS "$BASE2/running-scans" 2>/dev/null)
wait "$RUNLIST_PID" 2>/dev/null || true
sleep 5
after=$(curl -fsS "$BASE2/running-scans" 2>/dev/null)
if echo "$running" | python3 -c "
import sys, json
rows = json.load(sys.stdin)
r = [x for x in rows if x['project'] == 'runlist']
assert r and r[0]['version'] == '2.0' and r[0]['id'] and r[0]['startedAt'] > 0, rows
" && echo "$after" | python3 -c "
import sys, json
assert not [x for x in json.load(sys.stdin) if x['project'] == 'runlist']
"; then
    pass "/running-scans lists a scan while it runs and drops it when it ends"
else
    fail "/running-scans contract violated" "during: $running after: $after"
fi

echo "== /scan-attach and /scan-cancel: follow a running scan from another tab =="
# A saved SSE body, normalized to the same JSON array sse_events prints.
sse_file_events() { # $1=file
    python3 - "$1" <<'PARSE'
import sys, json
events, ev, data = [], None, []
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    line = line.rstrip("\n")
    if line.startswith("event: "):
        ev = line[len("event: "):]
    elif line.startswith("data: "):
        data.append(line[len("data: "):])
    elif line == "" and ev is not None:
        try:
            parsed = json.loads("\n".join(data)) if data else None
        except ValueError:
            parsed = "\n".join(data)
        events.append({"event": ev, "data": parsed})
        ev, data = None, []
print(json.dumps(events))
PARSE
}
hb_count() { wc -l < "$STUB_HEARTBEAT" 2>/dev/null | tr -d ' ' || echo 0; }

# The starting tab learns the run id first, from a `started` event.
echo hang > "$STUB_MODE_FILE"
rm -f "$STUB_HEARTBEAT"
curl -sN --max-time 8 "$BASE2/scan-stream?project=follow&version=1.0&source=current-dir" > "$WORK/owner.sse" 2>/dev/null &
OWNER_PID=$!
sleep 1.5
# Two tabs join while it runs: each gets the log so far, then the live lines.
curl -sN --max-time 2.5 "$BASE2/scan-attach?id=follow_1.0" > "$WORK/tab1.sse" 2>/dev/null &
TAB1_PID=$!
curl -sN --max-time 2.5 "$BASE2/scan-attach?id=follow_1.0" > "$WORK/tab2.sse" 2>/dev/null &
TAB2_PID=$!
wait "$TAB1_PID" "$TAB2_PID" 2>/dev/null || true
if sse_file_events "$WORK/owner.sse" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
assert evs[0]['event'] == 'started', evs[:2]
d = evs[0]['data']
assert d['id'] == 'follow_1.0' and d['attached'] is False and d['project'] == 'follow', d
"; then
    pass "scan-stream opens with a started event that names the run id"
else
    fail "scan-stream started event missing" "$(head -c 400 "$WORK/owner.sse")"
fi
for tab in tab1 tab2; do
    if sse_file_events "$WORK/$tab.sse" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
assert evs[0]['event'] == 'started', evs[:2]
d = evs[0]['data']
assert d['id'] == 'follow_1.0' and d['attached'] is True and d['version'] == '1.0' and d['droppedLines'] == 0, d
logs = [e['data'] for e in evs if e['event'] == 'log']
# Replayed: printed before the tab joined.
assert any('[stub] scanning follow 1.0' in l for l in logs), logs[:5]
ticks = [int(l.split()[-1]) for l in logs if l.startswith('[stub] tick')]
# Live: printed after it joined (1.5 s in, a tick every 0.2 s), with none lost.
assert ticks and ticks[0] == 0 and max(ticks) >= 12, ticks
assert ticks == list(range(len(ticks))), ticks
"; then
        pass "/scan-attach ($tab) replays the log so far and follows the new lines"
    else
        fail "/scan-attach ($tab) replay or follow" "$(head -c 600 "$WORK/$tab.sse")"
    fi
done

# Cancel from one tab, once: the scan stops, a following tab gets a done event
# that says it was cancelled, and the run is no longer listed.
curl -sN --max-time 8 "$BASE2/scan-attach?id=follow_1.0" > "$WORK/tab3.sse" 2>/dev/null &
TAB3_PID=$!
sleep 0.5
c1=$(curl -s -X POST "$BASE2/scan-cancel?id=follow_1.0")
c2=$(curl -s -X POST "$BASE2/scan-cancel?id=follow_1.0")
wait "$TAB3_PID" 2>/dev/null || true
wait "$OWNER_PID" 2>/dev/null || true
sleep 1.5
hb1=$(hb_count); sleep 1; hb2=$(hb_count)
after=$(curl -fsS "$BASE2/running-scans" 2>/dev/null)
if [ "$c1" = '{"cancelling": true}' ] && echo "$c2" | grep -q '"cancelling": false' \
    && [ "$hb1" = "$hb2" ] && [ ! -e "$OUT2/follow_1.0" ] \
    && echo "$after" | python3 -c "import sys,json; assert not [x for x in json.load(sys.stdin) if x['id'] == 'follow_1.0']" \
    && sse_file_events "$WORK/tab3.sse" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
done = [e for e in evs if e['event'] == 'done']
assert len(done) == 1 and done[0]['data']['ok'] is False and done[0]['data']['cancelled'] is True, done
"; then
    pass "/scan-cancel stops the scan once; a following tab gets done with cancelled:true"
else
    fail "/scan-cancel contract" "c1=$c1 c2=$c2 hb $hb1->$hb2 after=$after $(tail -c 300 "$WORK/tab3.sse")"
fi
if sse_file_events "$WORK/owner.sse" | python3 -c "
import sys, json
done = [e for e in json.load(sys.stdin) if e['event'] == 'done']
assert len(done) == 1 and done[0]['data']['cancelled'] is True, done
"; then
    pass "the starting tab gets the same cancelled done event"
else
    fail "starting tab did not see the cancel" "$(tail -c 300 "$WORK/owner.sse")"
fi

# Once a cancelled scan has sent its done event it is no longer listed, even
# while the server is still cleaning up after it (a cancelled run waits a
# second between its two container sweeps before it releases its folder).
echo hang > "$STUB_MODE_FILE"
curl -sN --max-time 8 "$BASE2/scan-stream?project=stopq&version=1.0&source=current-dir" >/dev/null 2>&1 &
STOPQ_OWNER=$!
sleep 1
curl -sN --max-time 8 "$BASE2/scan-attach?id=stopq_1.0" > "$WORK/stopq.sse" 2>/dev/null &
STOPQ_TAB=$!
sleep 0.5
during=$(curl -fsS "$BASE2/running-scans" 2>/dev/null)
curl -s -X POST "$BASE2/scan-cancel?id=stopq_1.0" >/dev/null
for _ in $(seq 1 80); do
    grep -q '^event: done' "$WORK/stopq.sse" 2>/dev/null && break
    sleep 0.1
done
right_after=$(curl -fsS "$BASE2/running-scans" 2>/dev/null)
wait "$STOPQ_TAB" "$STOPQ_OWNER" 2>/dev/null || true
if grep -q '^event: done' "$WORK/stopq.sse" \
    && echo "$during" | python3 -c "import sys,json; assert [x for x in json.load(sys.stdin) if x['id'] == 'stopq_1.0']" \
    && echo "$right_after" | python3 -c "import sys,json; assert not [x for x in json.load(sys.stdin) if x['id'] == 'stopq_1.0']"; then
    pass "/running-scans drops a cancelled scan as soon as it has stopped"
else
    fail "/running-scans still lists a stopped scan" "during: $during right after done: $right_after"
fi

# The starting tab closes; a tab that joined keeps the scan running past the
# grace, and once that tab closes too the scan stops after the grace.
rm -f "$STUB_HEARTBEAT"
curl -sN --max-time 1.5 "$BASE2/scan-stream?project=keep&version=1.0&source=current-dir" >/dev/null 2>&1 &
OWNER_PID=$!
sleep 0.8
curl -sN --max-time 6 "$BASE2/scan-attach?id=keep_1.0" > "$WORK/keep.sse" 2>/dev/null &
KEEP_PID=$!
wait "$OWNER_PID" 2>/dev/null || true
sleep 4.5
hb1=$(hb_count); sleep 0.8; hb2=$(hb_count)
wait "$KEEP_PID" 2>/dev/null || true
sleep 4.5
hb3=$(hb_count); sleep 1; hb4=$(hb_count)
if [ "$hb2" -gt "$hb1" ] && [ "$hb3" = "$hb4" ] && [ ! -e "$OUT2/keep_1.0" ]; then
    pass "a joined tab keeps a scan running after the starting tab closed; with no tab left it stops after the grace"
else
    fail "reattach grace" "hb $hb1->$hb2 (should grow), $hb3->$hb4 (should stay)"
fi

# A reload: the starting tab closes and a new one joins within the grace.
rm -f "$STUB_HEARTBEAT"
curl -sN --max-time 1 "$BASE2/scan-stream?project=reload&version=1.0&source=current-dir" >/dev/null 2>&1 || true
sleep 1
curl -sN --max-time 2 "$BASE2/scan-attach?id=reload_1.0" > "$WORK/reload.sse" 2>/dev/null || true
if sse_file_events "$WORK/reload.sse" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
assert evs[0]['event'] == 'started' and evs[0]['data']['attached'] is True, evs[:1]
assert any(e['event'] == 'log' and e['data'].startswith('[stub] tick') for e in evs), evs[:3]
"; then
    pass "a reloaded tab joins the scan it started within the grace"
else
    fail "reload reattach" "$(head -c 400 "$WORK/reload.sse")"
fi
curl -s -X POST "$BASE2/scan-cancel?id=reload_1.0" >/dev/null
sleep 2

# A scan that just ended still replays to its done event.
echo ok > "$STUB_MODE_FILE"
sse_events "project=ended&version=1.0&source=current-dir" >/dev/null
curl -sN --max-time 3 "$BASE2/scan-attach?id=ended_1.0" > "$WORK/ended.sse" 2>/dev/null || true
if sse_file_events "$WORK/ended.sse" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
assert evs[0]['event'] == 'started', evs[:1]
assert evs[-1]['event'] == 'done' and evs[-1]['data']['ok'] is True and evs[-1]['data']['id'] == 'ended_1.0', evs[-1:]
assert any(e['event'] == 'log' and '[stub] done' in e['data'] for e in evs), evs
"; then
    pass "/scan-attach on a scan that just ended replays its log and done event"
else
    fail "ended-scan replay" "$(head -c 400 "$WORK/ended.sse")"
fi
# ...but cancelling it does nothing.
cend=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE2/scan-cancel?id=ended_1.0")
[ "$cend" = "404" ] && pass "/scan-cancel on an ended scan answers 404" || fail "/scan-cancel ended" "$cend"

# A scan waiting for another scan of the same folder: the scanner's wait line
# becomes a `waiting` event the running view shows, and its "starts now" line
# ends the wait. The [INFO] lines stay in the log and are not warnings.
echo waitturn > "$STUB_MODE_FILE"
events=$(sse_events "project=waitturn&version=1.0&source=current-dir")
if echo "$events" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
kinds = [(e['event'], e['data']) for e in evs]
wi = [i for i, (k, d) in enumerate(kinds) if k == 'waiting']
assert len(wi) == 2, kinds
first, last = kinds[wi[0]][1], kinds[wi[1]][1]
assert first['waiting'] is True and first['code'] == 'SAME_FOLDER_SCAN_RUNNING', first
assert first['detail'].startswith('[INFO] Another scan of this folder is running (a command-line scan'), first
assert last == {'waiting': False, 'code': 'SAME_FOLDER_SCAN_RUNNING'}, last
logs = [(i, d) for i, (k, d) in enumerate(kinds) if k == 'log']
wait_log = [i for i, d in logs if 'Another scan of this folder is running' in d]
end_log = [i for i, d in logs if 'this scan starts now' in d]
# Each event follows its own log line.
assert wait_log and wait_log[0] < wi[0] < end_log[0] < wi[1], (wait_log, wi, end_log)
done = [d for k, d in kinds if k == 'done'][0]
assert done['ok'] is True, done
assert not any('this folder' in w for w in (done.get('warnings') or [])), done.get('warnings')
"; then
    pass "the same-folder wait line gives a waiting event, the starts-now line clears it, neither is a warning"
else
    fail "same-folder waiting events" "$events"
fi

# A tab that joins while the scan waits is sent the wait after the log so far.
echo waithang > "$STUB_MODE_FILE"
rm -f "$STUB_HEARTBEAT"
curl -sN --max-time 6 "$BASE2/scan-stream?project=waitjoin&version=1.0&source=current-dir" > /dev/null 2>&1 &
WOWNER_PID=$!
sleep 1.5
curl -sN --max-time 1.5 "$BASE2/scan-attach?id=waitjoin_1.0" > "$WORK/waitjoin.sse" 2>/dev/null || true
curl -s -X POST "$BASE2/scan-cancel?id=waitjoin_1.0" >/dev/null
wait "$WOWNER_PID" 2>/dev/null || true
if sse_file_events "$WORK/waitjoin.sse" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
assert evs[0]['event'] == 'started' and evs[0]['data']['attached'] is True, evs[:1]
kinds = [e['event'] for e in evs]
assert kinds.count('waiting') == 1, kinds
w = evs[kinds.index('waiting')]['data']
assert w['waiting'] is True and w['code'] == 'SAME_FOLDER_SCAN_RUNNING', w
wait_log = [i for i, e in enumerate(evs) if e['event'] == 'log' and 'Another scan of this folder' in e['data']]
assert wait_log and wait_log[0] < kinds.index('waiting'), kinds
"; then
    pass "/scan-attach replays a same-folder wait still under way after the log so far"
else
    fail "/scan-attach waiting replay" "$(head -c 600 "$WORK/waitjoin.sse")"
fi
sleep 1.5
echo ok > "$STUB_MODE_FILE"

# The replay keeps only a wait still under way: one that has ended, or a scan
# that has ended, sends none. Lines that are not the scanner's wait give none.
if python3 - "$ROOT_DIR" <<'PY'
import json, os, sys
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
wait = "[INFO] Another scan of this folder is running (a web UI scan); this scan waits for it to finish, so that neither one sees the other's build files. Cancel this scan to stop waiting."
end = "[INFO] The earlier scan of this folder has finished; this scan starts now."
on = server.same_folder_wait_event(wait)
assert on["waiting"] is True and on["code"] == "SAME_FOLDER_SCAN_RUNNING" and on["detail"] == wait, on
assert server.same_folder_wait_event(end) == {"waiting": False, "code": "SAME_FOLDER_SCAN_RUNNING"}
for other in ("[INFO] scanning", "[WARN] a previous scan of this folder (x) appears to still be running", None, 3,
              "[stub] [INFO] Another scan of this folder is running"):
    assert server.same_folder_wait_event(other) is None, other
b = server._ScanBroadcast("w_1", {})
b.publish("log", json.dumps(wait))
b.publish("waiting", json.dumps(on))
b.publish("progress", json.dumps({"phase": "pull", "complete": 1, "total": 2}))
_, replay, _ = b.attach()
assert ("waiting", json.dumps(on)) in replay, replay
assert [e for e, _ in replay].index("waiting") > [e for e, _ in replay].index("log"), replay
b.publish("waiting", json.dumps(server.same_folder_wait_event(end)))
_, replay, _ = b.attach()
assert not [e for e, _ in replay if e == "waiting"], replay
b.publish("waiting", json.dumps(on))
b.publish("done", json.dumps({"ok": False}))
_, replay, _ = b.attach()
assert not [e for e, _ in replay if e == "waiting"] and replay[-1][0] == "done", replay
PY
then
    pass "the replay keeps a same-folder wait only while it is under way"
else
    fail "same-folder wait replay rules"
fi

# The source folder's lock, shared with the command line (take_source_lock in
# scripts/bomlens.sh): the server takes it on the user's own folder before it
# copies the folder, holds it until the scan ends, and tells the scanner so.
echo "== source folder lock: taken before the copy, shared with the command line =="
LK="$WORK/lk"; mkdir -p "$LK/state" "$LK/out" "$LK/added/rust" "$LK/log"
printf '[package]\nname = "rust"\nversion = "0.5.0"\n' > "$LK/added/rust/Cargo.toml"
LK_SELF=0123456789ab
cat > "$WORK/bin/lk-run-scan" <<'LKSTUB'
#!/bin/bash
# Records what the scan saw: the lock key it was handed, whether the scanned
# copy holds a Cargo.lock, and who held the folder's lock meanwhile.
d="$LK_DIR/log/${PROJECT_VERSION}"
{ echo "HELD=${BOMLENS_SOURCE_LOCK_HELD:-}"
  echo "SOURCE_ROOT=${SOURCE_ROOT:-}"
  echo "MODE=${MODE:-}"
  echo "TARGET_DIR=${TARGET_DIR:-}"
  echo "CARGO_LOCK=$([ -e "${SOURCE_ROOT:-/nonexistent}/Cargo.lock" ] && echo yes || echo no)"
  echo "LOCK_PID=$(cat "$LK_DIR/state/${BOMLENS_SOURCE_LOCK_HELD:-none}.lock/pid" 2>/dev/null)"
} > "$d.env"
python3 -c 'import time; print(time.time())' > "$d.start"
sleep "$(cat "$LK_DIR/secs" 2>/dev/null || echo 0)"
printf '{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[]}' > "${PROJECT_NAME}_${PROJECT_VERSION}_bom.json"
python3 -c 'import time; print(time.time())' > "$d.end"
LKSTUB
chmod +x "$WORK/bin/lk-run-scan"
LK_PORT=$((PORT + 6)); LK_BASE="http://127.0.0.1:${LK_PORT}"
SBOM_OUTPUT_DIR="$LK/out" UI_PORT="$LK_PORT" SBOM_UI_HOST_DIR="$LK/launch" \
    SBOM_UI_SCAN_ROOTS="$LK/added|C:\\Users\\Dev\\added" BOMLENS_STATE_DIR="$LK/state" HOSTNAME="$LK_SELF" \
    SBOM_RUN_SCAN="$WORK/bin/lk-run-scan" SBOM_DOCKER_SOCK="$WORK/no-such.sock" BOMLENS_REATTACH_GRACE=2 \
    LK_DIR="$LK" python3 "$SERVER" > "$WORK/server-lk.log" 2>&1 &
LK_PID=$!
disown "$LK_PID" 2>/dev/null || true
trap 'kill "$LK_PID" 2>/dev/null; cleanup2; cleanup' EXIT
for _ in $(seq 1 30); do curl -fsS "$LK_BASE/capabilities" >/dev/null 2>&1 && break; sleep 0.3; done
# source_lock_key from one of the shell scripts.
lk_shell_key() { # <script> <path>
    ( eval "$(awk '$0 ~ "^guard_hash\\(\\) \\{" { i = 1 } i { print } i && $0 == "}" { exit }' "$1")"
      eval "$(awk '$0 ~ "^source_lock_key\\(\\) \\{" { i = 1 } i { print } i && $0 == "}" { exit }' "$1")"
      source_lock_key "$2" )
}
# The key the command line computes for this folder as Git Bash names it.
LK_KEY="$(lk_shell_key "$ROOT_DIR/scripts/bomlens.sh" 'C:/Users/Dev/added/rust')"
LK_LOCK="$LK/state/$LK_KEY.lock"
lk_scan() { # <version> -> SSE body in $LK/<version>.sse
    curl -sN "$LK_BASE/scan-stream?project=rust&version=$1&source=scan-target-src&target=$LK/added/rust" > "$LK/$1.sse" 2>/dev/null
}
lk_copies() { find "$LK/out/.srccopy" -mindepth 1 -maxdepth 1 2>/dev/null | wc -l | tr -d ' '; }

# The keys agree: the server's source_lock_key and the two shell ones, for the
# Windows forms (Git Bash C:/..., the desktop app C:\...) and POSIX paths; and
# a picked folder maps to the host path the command line would name.
LK_ROWS=""
for p in 'C:/Users/Dev/rt' 'C:\Users\Dev\rt' 'c:/users/dev/rt/' 'C:\Users\Dev\rt\' 'C:' 'C:/' '/home/u/rt' '/home/u/rt/' '/Users/Ünï/rt'; do
    LK_ROWS="$LK_ROWS$p|$(lk_shell_key "$ROOT_DIR/scripts/bomlens.sh" "$p")|$(lk_shell_key "$ROOT_DIR/docker/entrypoint.sh" "$p")"$'\n'
done
if python3 - "$ROOT_DIR" "$LK_ROWS" "$LK" <<'PY'
import os, sys
os.environ["SBOM_UI_HOST_DIR"] = "C:\\Users\\Dev\\proj"
os.environ["SBOM_UI_SCAN_ROOTS"] = sys.argv[3] + "/added|C:\\Users\\Dev\\added"
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
rows = [line.split("|") for line in sys.argv[2].splitlines() if line]
assert len(rows) == 9, rows
for path, cli, entry in rows:
    assert server.source_lock_key(path) == cli == entry, (path, server.source_lock_key(path), cli, entry)
keys = [server.source_lock_key(r[0]) for r in rows]
assert len(set(keys[0:4])) == 1 and len(set(keys[4:6])) == 1 and len(set(keys[6:8])) == 1, keys
assert server.source_folder_host_path(sys.argv[3] + "/added/rust") == "C:/Users/Dev/added/rust"
assert server.source_folder_host_path(sys.argv[3] + "/added") == "C:/Users/Dev/added"
assert server.source_folder_host_path(os.path.join(server.SRC_DIR, "rust")) == "C:/Users/Dev/proj/rust"
assert server.source_folder_host_path(server.SRC_DIR) == "C:/Users/Dev/proj"
assert server.source_folder_host_path("/elsewhere") == ""
PY
then
    pass "the server, the command line and the scanner key one folder's lock the same way (Windows and POSIX forms), from the user's folder"
else
    fail "source folder lock keys differ"
fi

# A root filesystem picked with the deep-scan toggle on (source=scan-target-src,
# the form's default) is read as a root filesystem, as with the toggle off and as
# the command line reads a folder of this shape. A source folder stays a source scan.
echo "== deep-scan toggle on a root filesystem folder =="
mkdir -p "$LK/added/rfs/etc" "$LK/added/rfs/usr/bin" "$LK/added/rfs/var/lib/dpkg" \
    "$LK/added/notrfs/etc" "$LK/added/notrfs/lib"
printf 'Package: bash\nStatus: install ok installed\nVersion: 5.2\n\n' > "$LK/added/rfs/var/lib/dpkg/status"
printf '[package]\nname = "n"\nversion = "0.1.0"\n' > "$LK/added/notrfs/Cargo.toml"
echo 0 > "$LK/secs"
mkdir -p "$LK/added/nodb/etc" "$LK/added/nodb/usr/bin" "$LK/added/nodb/lib"
for _v in rfs-deep:scan-target-src:rfs rfs-plain:rootfs-dir:rfs src-deep:scan-target-src:notrfs \
          rfs-asrc:scan-target-src:rfs nodb-deep:scan-target-src:nodb nodb-plain:rootfs-dir:nodb; do
    IFS=: read -r _ver _src _dir <<< "$_v"
    _extra=""
    case "$_ver" in rfs-asrc) _extra="&as_source=true" ;; rfs-deep) _extra="&exclude=vendor&reachability=true&build_tool=maven" ;; esac
    curl -sN --max-time 30 "$LK_BASE/scan-stream?project=rfs&version=$_ver&source=$_src&target=$LK/added/$_dir$_extra" > "$LK/$_ver.sse" 2>/dev/null
done
if grep -qx "MODE=ROOTFS" "$LK/log/rfs-deep.env" && grep -qx "TARGET_DIR=$LK/added/rfs" "$LK/log/rfs-deep.env" \
   && grep -qx "MODE=ROOTFS" "$LK/log/rfs-plain.env" \
   && grep -q "this folder is a root filesystem" "$LK/rfs-deep.sse" \
   && ! grep -q "this folder is a root filesystem" "$LK/rfs-plain.sse"; then
    pass "a root filesystem folder scans as ROOTFS with the deep-scan toggle on, and says so"
else
    fail "deep-scan toggle on a root filesystem did not route to ROOTFS" "$(cat "$LK/log/rfs-deep.env" 2>/dev/null; head -c 600 "$LK/rfs-deep.sse")"
fi
if grep -qx "MODE=SOURCE" "$LK/log/src-deep.env"; then
    pass "a source folder (etc/ and lib/ only) still scans as SOURCE with the toggle on"
else
    fail "a source folder no longer scans as SOURCE" "$(cat "$LK/log/src-deep.env" 2>/dev/null)"
fi
# as_source=true keeps the source scan of a folder shaped like a root filesystem.
if grep -qx "MODE=SOURCE" "$LK/log/rfs-asrc.env" && ! grep -q "this folder is a root filesystem" "$LK/rfs-asrc.sse"; then
    pass "as_source=true keeps a root-filesystem-shaped folder as a SOURCE scan"
else
    fail "as_source=true did not keep the SOURCE scan" "$(cat "$LK/log/rfs-asrc.env" 2>/dev/null)"
fi
# The rerouted scan is recorded as the directory input it ran as, without the
# excludes and build tool that do not apply to it, and the log says so.
if python3 - "$LK" <<'PY'
import glob, json, sys
lk = sys.argv[1]
def meta(ver):
    (f,) = glob.glob("%s/out/rfs_%s*/.scanmeta.json" % (lk, ver))
    return json.load(open(f))
m = meta("rfs-deep")
assert m["source"] == "rootfs-dir" and m["exclude"] == [] and m["buildTool"] == "auto", m
assert meta("rfs-plain")["source"] == "rootfs-dir"
assert meta("rfs-asrc")["source"] == "scan-target-src", meta("rfs-asrc")
# The choice is recorded, so a re-scan with the same settings keeps it.
assert meta("rfs-asrc")["asSource"] is True and meta("rfs-deep")["asSource"] is False, (meta("rfs-asrc"), meta("rfs-deep"))
sse = open(lk + "/rfs-deep.sse").read()
assert "do not apply to a root filesystem scan" in sse, sse[:800]
assert "do not apply to a root filesystem scan" not in open(lk + "/rfs-plain.sse").read()
PY
then
    pass "a rerouted root filesystem scan records source rootfs-dir and no exclude or build tool, and the log says they do not apply"
else
    fail "rerouted root filesystem scan record or log"
fi
# A root filesystem without an apk, dpkg or rpm database: warned about, with or
# without the toggle, and scanned as ROOTFS when the firmware image is not here.
if grep -qx "MODE=ROOTFS" "$LK/log/nodb-deep.env" && grep -qx "MODE=ROOTFS" "$LK/log/nodb-plain.env" \
   && grep -q "has no package database" "$LK/nodb-deep.sse" && grep -q "has no package database" "$LK/nodb-plain.sse" \
   && ! grep -q "has no package database" "$LK/rfs-deep.sse"; then
    pass "a root filesystem with no package database is warned about and stays ROOTFS without the firmware image, toggle on or off"
else
    fail "root filesystem without a package database" "$(cat "$LK/log/nodb-deep.env" 2>/dev/null; head -c 800 "$LK/nodb-deep.sse")"
fi
if grep -q "package database as a root" "$ROOT_DIR/docker/web/server.py"; then
    fail "the rerouted scan's log still says it reads the package database"
else
    pass "the rerouted scan's log does not claim a package database"
fi
# A root filesystem with no package database goes to the firmware image when the
# engine holds it; the deep CVE switch does not apply there, and the log says so.
FWR="$WORK/fwr"; mkdir -p "$FWR/bin" "$FWR/out" "$FWR/root/nodb/etc" "$FWR/root/nodb/usr/bin" "$FWR/root/nodb/lib"
cat > "$FWR/bin/docker" <<'FWDOCKER'
#!/bin/bash
echo "docker $*" >> "$FWR_DIR/docker.log"
[ "$1 $2" = "image inspect" ] && exit 0
exit 1
FWDOCKER
chmod +x "$FWR/bin/docker"; : > "$FWR/sock"
FWR_PORT=$((PORT + 41))
FWR_DIR="$FWR" PATH="$FWR/bin:$PATH" SBOM_OUTPUT_DIR="$FWR/out" UI_PORT="$FWR_PORT" SBOM_UI_SCAN_ROOTS="$FWR/root|/host/root" \
    SBOM_DOCKER_SOCK="$FWR/sock" SBOM_FIRMWARE_IMAGE="fw:img" HOSTNAME=fwrselfcid python3 "$SERVER" > "$WORK/server-fwr.log" 2>&1 &
FWR_PID=$!
disown "$FWR_PID" 2>/dev/null || true
for _ in $(seq 1 30); do curl -fsS "http://127.0.0.1:$FWR_PORT/capabilities" >/dev/null 2>&1 && break; sleep 0.3; done
curl -sN --max-time 20 "http://127.0.0.1:$FWR_PORT/scan-stream?project=fwr&version=1.0&source=scan-target-src&target=$FWR/root/nodb&deep_cve=true" > "$FWR/sse" 2>/dev/null
kill "$FWR_PID" 2>/dev/null
if grep -q "identifying its binaries by signature with the firmware image" "$FWR/sse" \
   && grep -q "Deep CVE matching does not apply to a firmware scan" "$FWR/sse"; then
    pass "a root filesystem with no package database goes to the firmware image, and the log says deep CVE matching does not apply"
else
    fail "firmware route of a root filesystem with no package database" "$(head -c 900 "$FWR/sse")"
fi
# has_package_db mirrors the command line's; firmware_image_present asks the engine.
mkdir -p "$LK/fw/bin" "$LK/pdb/var/lib/rpm" "$LK/pdb2/lib/apk/db"
: > "$LK/pdb2/lib/apk/db/installed"
printf '#!/bin/sh\n[ "$1 $2" = "image inspect" ] && [ "$3" = "fw:img" ] && exit 0\nexit 1\n' > "$LK/fw/bin/docker"; chmod +x "$LK/fw/bin/docker"
: > "$LK/fw/sock"
if PATH="$LK/fw/bin:$PATH" SBOM_DOCKER_SOCK="$LK/fw/sock" python3 - "$ROOT_DIR" "$LK" <<'PY'
import os, sys
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
lk = sys.argv[2]
server.ALLOWED_SCAN_ROOTS = [lk + "/pdb"]
assert not server.has_package_db(lk + "/pdb2")  # outside every scan root
server.ALLOWED_SCAN_ROOTS = [lk]
assert server.has_package_db(lk + "/pdb") and server.has_package_db(lk + "/pdb2")
assert not server.has_package_db(lk + "/added/nodb") and server.has_package_db(lk + "/added/rfs")
server.FIRMWARE_IMAGE = "fw:img"
assert server.firmware_image_present() is True
server.FIRMWARE_IMAGE = "other:img"
assert server.firmware_image_present() is False
os.environ["SBOM_DOCKER_SOCK"] = lk + "/no-such.sock"
assert server.firmware_image_present() is False
PY
then
    pass "has_package_db reads apk, dpkg and rpm databases; firmware_image_present needs the socket and the image in the engine"
else
    fail "has_package_db / firmware_image_present"
fi

# A command-line scan holds the folder (and has a Cargo.lock of its build in
# it for now): the web scan waits, says so, copies nothing until the lock is
# freed, then scans a copy without that file.
mkdir -p "$LK_LOCK"; echo 4242 > "$LK_LOCK/pid"; echo cli > "$LK_LOCK/origin"
echo '# from the command-line build' > "$LK/added/rust/Cargo.lock"
echo 0 > "$LK/secs"
lk_scan c1 & LKC1=$!
sleep 2.5
LK_EARLY_COPIES="$(lk_copies)"; LK_EARLY_STARTED="$([ -e "$LK/log/c1.start" ] && echo yes || echo no)"
cp "$LK/c1.sse" "$LK/c1-early.sse"
rm -f "$LK/added/rust/Cargo.lock"; rm -rf "$LK_LOCK"
wait "$LKC1"
if [ "$LK_EARLY_COPIES" = 0 ] && [ "$LK_EARLY_STARTED" = no ] \
   && sse_file_events "$LK/c1-early.sse" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
kinds = [e['event'] for e in evs]
assert 'waiting' in kinds and 'done' not in kinds, kinds
w = evs[kinds.index('waiting')]['data']
assert w['waiting'] is True and w['code'] == 'SAME_FOLDER_SCAN_RUNNING', w
assert 'a command-line scan, process 4242 on this computer' in w['detail'], w
logs = [e['data'] for e in evs if e['event'] == 'log']
assert any('the next command-line scan of the folder clears it' in l for l in logs), logs
assert not any('writable copy' in l for l in logs), logs
" && sse_file_events "$LK/c1.sse" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
kinds = [e['event'] for e in evs]
assert kinds.count('waiting') == 2 and evs[-1]['event'] == 'done' and evs[-1]['data']['ok'] is True, kinds
assert evs[[i for i, k in enumerate(kinds) if k == 'waiting'][1]]['data']['waiting'] is False
logs = [e['data'] for e in evs if e['event'] == 'log']
starts = [i for i, l in enumerate(logs) if 'this scan starts now' in l]
copies = [i for i, l in enumerate(logs) if 'writable copy' in l]
assert starts and copies and starts[0] < copies[0], logs
" && grep -qx "HELD=$LK_KEY" "$LK/log/c1.env" && grep -qx 'CARGO_LOCK=no' "$LK/log/c1.env" \
   && grep -qx "LOCK_PID=$LK_PID" "$LK/log/c1.env" && [ ! -e "$LK_LOCK" ] && [ "$(lk_copies)" = 0 ]; then
    pass "a command-line scan's lock makes a web scan of the folder wait before it copies it, then scan a clean copy and free the lock"
else
    fail "web scan behind a command-line lock" "early=$LK_EARLY_COPIES/$LK_EARLY_STARTED $(tr '\n' ' ' < "$LK/log/c1.env" 2>/dev/null) $(head -c 600 "$LK/c1.sse")"
fi

# Cancelled while it waits: no copy, no scan, and the command line's lock stays.
mkdir -p "$LK_LOCK"; echo 4242 > "$LK_LOCK/pid"; echo cli > "$LK_LOCK/origin"
lk_scan c2 & LKC2=$!
sleep 1.5
curl -s -X POST "$LK_BASE/scan-cancel?id=rust_c2" >/dev/null
wait "$LKC2"
if sse_file_events "$LK/c2.sse" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
assert evs[-1]['event'] == 'done' and evs[-1]['data']['ok'] is False and evs[-1]['data']['cancelled'] is True, evs[-1:]
" && [ ! -e "$LK/log/c2.start" ] && [ "$(lk_copies)" = 0 ] && [ "$(cat "$LK_LOCK/origin" 2>/dev/null)" = cli ]; then
    pass "a web scan cancelled while it waits makes no copy, runs nothing and leaves the other scan's lock"
else
    fail "cancel while waiting" "$(head -c 600 "$LK/c2.sse")"
fi
rm -rf "$LK_LOCK"

# A web scan that holds the folder makes a second web scan of it (another
# version) wait until the first has ended.
echo 3 > "$LK/secs"
lk_scan w1 & LKW1=$!
for _ in $(seq 1 50); do [ -e "$LK/log/w1.start" ] && break; sleep 0.1; done
lk_scan w2 & LKW2=$!
sleep 1.5
LK_W2_EARLY="$([ -e "$LK/log/w2.start" ] && echo yes || echo no)"
cp "$LK/w2.sse" "$LK/w2-early.sse"
echo 0 > "$LK/secs"
wait "$LKW1"; wait "$LKW2"
if [ "$LK_W2_EARLY" = no ] && sse_file_events "$LK/w2-early.sse" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
w = [e['data'] for e in evs if e['event'] == 'waiting']
assert w and w[0]['waiting'] is True and '(a web UI scan)' in w[0]['detail'], w
" && python3 -c "
import sys
assert float(open(sys.argv[2]).read()) >= float(open(sys.argv[1]).read())
" "$LK/log/w1.end" "$LK/log/w2.start" && grep -qx "HELD=$LK_KEY" "$LK/log/w2.env" && [ ! -e "$LK_LOCK" ] \
   && ! grep -q 'Another scan of this folder' "$LK/w1.sse" && grep -q 'starts now' "$LK/w2.sse"; then
    pass "a web scan holding the folder makes a second web scan of it wait until it has ended"
else
    fail "two web scans of one folder" "early=$LK_W2_EARLY $(head -c 600 "$LK/w2.sse")"
fi

# Stale locks from scans in this container are taken over without a wait: one
# naming this server with no scan of it holding it (the server restarted in the
# same container), and one naming a scanner process that has ended.
( exit 0 ) & LK_DEAD=$!; wait "$LK_DEAD"
for holder in "$LK_PID" "$LK_DEAD"; do
    mkdir -p "$LK_LOCK"; echo "$holder" > "$LK_LOCK/pid"; echo "container $LK_SELF" > "$LK_LOCK/origin"
    lk_scan "s$holder"
done
if ! grep -q 'Another scan of this folder' "$LK/s$LK_PID.sse" "$LK/s$LK_DEAD.sse" \
   && [ -e "$LK/log/s$LK_PID.start" ] && [ -e "$LK/log/s$LK_DEAD.start" ] && [ ! -e "$LK_LOCK" ]; then
    pass "a stale lock from a scan in this container (this server's own, or an ended process) is taken over"
else
    fail "stale in-container lock" "$(grep -h 'Another scan' "$LK/s$LK_PID.sse" "$LK/s$LK_DEAD.sse" | head -2)"
fi
kill "$LK_PID" 2>/dev/null
trap 'cleanup2; cleanup' EXIT

# Every SOURCE scan that can start a build container holds its folder's lock
# from the server (an extracted upload too), and the leftovers of an earlier,
# interrupted scan of the folder are dealt with before the scan starts: the
# server runs the scanner in BOMLENS_GUARD_PREPARE_ONLY mode when the folder
# has a record, shows its lines as the scan's own, and hands the answer on in
# BOMLENS_GUARD_PREPARED (prepare_guard_state). Values of the two settings
# in the server's own environment never reach a scan.
echo "== leftover cleanup: done by the server before a SOURCE scan, under the server's lock =="
GP="$WORK/gp"; mkdir -p "$GP/state" "$GP/out" "$GP/log"
cat > "$WORK/bin/gp-run-scan" <<'GPSTUB'
#!/bin/bash
v="$PROJECT_VERSION"; d="$GP_DIR/log/$v"
lockpid="$(cat "$GP_DIR/state/${BOMLENS_SOURCE_LOCK_HELD:-none}.lock/pid" 2>/dev/null)"
if [ "${BOMLENS_GUARD_PREPARE_ONLY:-}" = 1 ]; then
    { echo "HOST=${SOURCE_ROOT_HOST:-}"; echo "HELD=${BOMLENS_SOURCE_LOCK_HELD:-}"
      echo "LOCK_PID=$lockpid"; echo "PREPARED=${BOMLENS_GUARD_PREPARED:-}"; } > "$d.prep"
    case "$v" in
        done) echo "[INFO] cleaning up build artifacts a previous, interrupted scan of this folder left behind..."
              echo "BOMLENS-GUARD-PREPARED done" ;;
        left) echo "[WARN] found a leftover-cleanup record for this folder that this tool did not write; leaving it in place." >&2
              echo "BOMLENS-GUARD-PREPARED left" ;;
        bogus) echo "BOMLENS-GUARD-PREPARED maybe" ;;
        hang) : > "$GP_DIR/hanging"; exec -a gp-prep-hang-sleep sleep 60 ;;
        restore)
            # The cleanup container runs (the record names it); the run then
            # sits in its attached docker run.
            k="$(printf '%s' "$SOURCE_ROOT_HOST" | sha256sum | awk '{print $1}')"
            echo bomlens-guard-11-22 > "$GP_DIR/state/$k/owner"
            : > "$GP_DIR/cleanup-running"
            exec -a gp-prep-hang-sleep sleep 60 ;;
    esac
    exit 0
fi
{ echo "PREPARED=${BOMLENS_GUARD_PREPARED:-}"; echo "HELD=${BOMLENS_SOURCE_LOCK_HELD:-}"
  echo "LOCK_PID=$lockpid"; echo "ONLY=${BOMLENS_GUARD_PREPARE_ONLY:-}"; } > "$d.scan"
echo "[INFO] the scan runs"
printf '{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[]}' > "${PROJECT_NAME}_${PROJECT_VERSION}_bom.json"
GPSTUB
chmod +x "$WORK/bin/gp-run-scan"
# docker wait NAME returns when the fake cleanup container has ended.
mkdir -p "$GP/bin"
cat > "$GP/bin/docker" <<'GPDOCKER'
#!/bin/bash
echo "docker $*" >> "$GP_DIR/docker.log"
if [ "$1" = wait ]; then
    while [ -e "$GP_DIR/cleanup-running" ]; do sleep 0.2; done
    echo "docker wait ended" >> "$GP_DIR/docker.log"
    echo 0
fi
exit 0
GPDOCKER
chmod +x "$GP/bin/docker"
python3 -c 'import sys,zipfile; z=zipfile.ZipFile(sys.argv[1],"w"); z.writestr("package.json","{}"); z.writestr("index.js",""); z.close()' "$GP/src.zip"
GP_PORT=$((PORT + 27)); GP_BASE="http://127.0.0.1:${GP_PORT}"
SBOM_OUTPUT_DIR="$GP/out" UI_PORT="$GP_PORT" SBOM_UI_HOST_DIR="/host/gp" \
    BOMLENS_STATE_DIR="$GP/state" HOSTNAME=0123456789ac \
    SBOM_RUN_SCAN="$WORK/bin/gp-run-scan" SBOM_DOCKER_SOCK="$WORK/no-such.sock" \
    BOMLENS_REATTACH_GRACE=1 BOMLENS_CANCEL_GRACE=2 \
    BOMLENS_GUARD_PREPARED=left BOMLENS_GUARD_PREPARE_ONLY=1 \
    PATH="$GP/bin:$PATH" GP_DIR="$GP" python3 "$SERVER" > "$WORK/server-gp.log" 2>&1 &
GP_PID=$!
disown "$GP_PID" 2>/dev/null || true
gp_ready=0
for _ in $(seq 1 30); do curl -fsS "$GP_BASE/capabilities" >/dev/null 2>&1 && { gp_ready=1; break; }; sleep 0.3; done
gp_scan() {  # gp_scan <version> <record: yes|no> <max seconds>
    local token
    token="$(curl -fsS -F "kind=zip" -F "file=@$GP/src.zip" "$GP_BASE/upload?kind=zip" \
        | python3 -c "import sys,json;print(json.load(sys.stdin).get('token',''))")"
    echo "$token" > "$GP/$1.token"
    if [ "$2" = yes ]; then
        local key
        key="$(printf '%s' "/host/gp/.uploads/$token/extracted" | sha256sum | awk '{print $1}')"
        mkdir -p "$GP/state/$key/snap"; echo old-sib > "$GP/state/$key/owner"
        echo "/host/gp/.uploads/$token/extracted" > "$GP/state/$key/path"
    fi
    curl -sN --max-time "$3" "$GP_BASE/scan-stream?project=gp&version=$1&source=zip-upload&token=$token" > "$GP/$1.sse"
}
if [ "$gp_ready" = 1 ]; then
    gp_scan norec no 30
    gp_scan "done" yes 30
    gp_scan left yes 30
    gp_scan none yes 30
    gp_scan bogus yes 30
    gp_scan hang yes 2
    for _ in $(seq 1 40); do
        [ -e "$GP/out/.cancelled/gp_hang.json" ] && ! pgrep -f gp-prep-hang-sleep >/dev/null && break
        sleep 0.5
    done
    sleep 1
    # A cancel while the cleanup container restores: the lock is held until
    # that container has ended, then freed.
    gp_scan restore yes 2
    for _ in $(seq 1 40); do grep -q "^docker wait bomlens-guard-11-22$" "$GP/docker.log" 2>/dev/null && break; sleep 0.25; done
    sleep 2
    ls "$GP/state" > "$GP/restore-held.ls"
    [ -e "$GP/out/.cancelled/gp_restore.json" ] && echo yes > "$GP/restore-early-cancelled"
    rm -f "$GP/cleanup-running"
    for _ in $(seq 1 40); do
        [ -e "$GP/out/.cancelled/gp_restore.json" ] && [ -z "$(find "$GP/state" -maxdepth 1 -name '*.lock')" ] && break
        sleep 0.25
    done
fi
if [ "$gp_ready" = 1 ] && GP_DIR="$GP" GP_PID="$GP_PID" python3 - <<'PY'
import json, os, re, subprocess
d = os.environ["GP_DIR"]; pid = os.environ["GP_PID"]
def kv(name):
    p = os.path.join(d, "log", name)
    if not os.path.exists(p):
        return None
    return dict(line.split("=", 1) for line in open(p).read().splitlines())
def logs(v):
    out = []
    for block in open(os.path.join(d, v + ".sse")).read().split("\n\n"):
        if block.startswith("event: log"):
            out.append(json.loads(block.split("data: ", 1)[1]))
    return out
def done_ok(v):
    s = open(os.path.join(d, v + ".sse")).read()
    return '"ok": true' in s.split("event: done", 1)[1] if "event: done" in s else False
for v in ("norec", "done", "left", "none", "bogus"):
    assert done_ok(v), (v, open(os.path.join(d, v + ".sse")).read()[-800:])
    sc = kv(v + ".scan")
    # The server holds the extracted upload's lock for the scan, and neither
    # setting from its own environment reaches the scan.
    assert re.fullmatch(r"[0-9a-f]{64}", sc["HELD"]) and sc["LOCK_PID"] == pid, (v, sc)
    assert sc["ONLY"] == "", (v, sc)
    assert not any("BOMLENS-GUARD-PREPARED" in ln for ln in logs(v)), (v, logs(v))
    assert logs(v).count("[INFO] the scan runs") == 1, (v, logs(v))
# No record: nothing runs before the scan. An extracted upload is removed
# after its scan, so the scan is told to write no record of its own
# (GUARD_NO_RECORD), whatever the prepare-only run answered.
assert kv("norec.prep") is None and kv("norec.scan")["PREPARED"] == "left"
# A record: the prepare-only run comes first, under the same lock, with the
# folder's host path and no answer of its own handed in.
for v in ("done", "left", "none", "bogus"):
    pr = kv(v + ".prep")
    tok = open(os.path.join(d, v + ".token")).read().strip()
    assert pr == {"HOST": "/host/gp/.uploads/%s/extracted" % tok, "HELD": kv(v + ".scan")["HELD"],
                  "LOCK_PID": pid, "PREPARED": ""}, (v, pr)
assert kv("done.scan")["PREPARED"] == "left"
lg = logs("done")
i = lg.index("[INFO] cleaning up build artifacts a previous, interrupted scan of this folder left behind...")
assert i < lg.index("[INFO] the scan runs"), lg
assert kv("left.scan")["PREPARED"] == "left"
assert any(ln.startswith("[WARN] found a leftover-cleanup record") for ln in logs("left")), logs("left")
assert kv("none.scan")["PREPARED"] == "left" and kv("bogus.scan")["PREPARED"] == "left"
# A cancel while it runs: the scan never starts, the run is recorded as
# cancelled, and no lock, upload folder or process is left.
assert kv("hang.prep") is not None and kv("hang.scan") is None
assert os.path.exists(os.path.join(d, "out", ".cancelled", "gp_hang.json"))
assert subprocess.run(["pgrep", "-f", "gp-prep-hang-sleep"], stdout=subprocess.DEVNULL).returncode != 0
assert not [n for n in os.listdir(os.path.join(d, "state")) if n.endswith(".lock")], os.listdir(os.path.join(d, "state"))
assert os.listdir(os.path.join(d, "out", ".uploads")) == [], os.listdir(os.path.join(d, "out", ".uploads"))
# Cancelled during the restore: the run stopped, the lock stayed while the
# cleanup container ran (docker wait), and was freed once it had ended.
held = open(os.path.join(d, "restore-held.ls")).read().split()
assert [n for n in held if n.endswith(".lock")], held
assert not os.path.exists(os.path.join(d, "restore-early-cancelled"))
dl = open(os.path.join(d, "docker.log")).read().splitlines()
assert dl.index("docker wait bomlens-guard-11-22") < dl.index("docker wait ended"), dl
assert kv("restore.scan") is None
assert os.path.exists(os.path.join(d, "out", ".cancelled", "gp_restore.json"))
assert not [n for n in os.listdir(os.path.join(d, "state")) if n.endswith(".lock")]
assert subprocess.run(["pgrep", "-f", "gp-prep-hang-sleep"], stdout=subprocess.DEVNULL).returncode != 0
# The records planted for the uploads name folders removed with them, and
# their containers do not run: each scan's end removed them.
assert not [n for n in os.listdir(os.path.join(d, "state")) if re.fullmatch(r"[0-9a-f]{64}", n)], os.listdir(os.path.join(d, "state"))
PY
then
    pass "SOURCE scan: the server holds an upload's lock, deals with the folder's leftovers first (done, left, no answer, a cancel, a cancel during the restore that holds the lock until the cleanup ends), and a scan of the extracted upload writes no record"
else
    fail "server-side leftover cleanup (see assertion above)" "$(tail -5 "$WORK/server-gp.log")"
fi
kill "$GP_PID" 2>/dev/null
pkill -f gp-prep-hang-sleep 2>/dev/null

# Records whose folder is gone: removed only when the record names one of
# this server's temporary trees under the results folder and its container
# does not run (sweep_orphan_guard_records). A record for any other folder
# stays with its snapshot, whatever its state: a disk not plugged in, an empty
# mount point, a renamed folder.
echo "== leftover-cleanup records whose folder is gone =="
OG="$WORK/og"; mkdir -p "$OG/state" "$OG/out/.srccopy/srccopy-00000000000000aa" "$OG/src" "$OG/added" "$OG/bin"
cat > "$OG/bin/docker" <<'OGDOCKER'
#!/bin/sh
echo "$*" >> "$OG_DIR/docker.log"
case "$*" in *fail-*) exit 1 ;; *run-live*) echo bomlens-sib-run-live ;; esac
exit 0
OGDOCKER
chmod +x "$OG/bin/docker"
if OG_DIR="$OG" PATH="$OG/bin:$PATH" BOMLENS_STATE_DIR="$OG/state" SBOM_OUTPUT_DIR="$OG/out" SRC_DIR="$OG/src" \
    SBOM_UI_HOST_DIR='C:\Users\Dev\proj' SBOM_UI_OUTPUT_HOST_DIR='C:\Users\Dev\sbom-output' \
    SBOM_UI_SCAN_ROOTS="$OG/added|/home/dev/added" python3 - "$ROOT_DIR" "$OG" <<'PY'
import os, sys
root, og = sys.argv[1], sys.argv[2]
sys.path.insert(0, os.path.join(root, "docker", "web"))
import server
server.SRC_DIR = os.path.join(og, "src")
out = os.path.join(og, "out")
H = "C:\\Users\\Dev\\sbom-output"
T = "a" * 32
tt = server.guard_record_temp_tree
assert tt(H + "\\.srccopy\\srccopy-0123456789abcdef") == os.path.join(out, ".srccopy", "srccopy-0123456789abcdef")
assert tt("c:/users/dev/SBOM-OUTPUT/.uploads/%s/extracted/proj" % T) == os.path.join(out, ".uploads", T, "extracted")
assert tt(H + "/.uploads/git-0123456789abcdef/repo") == os.path.join(out, ".uploads", "git-0123456789abcdef")
assert tt(H + "/.srccopy-0123456789abcdef/sub") == os.path.join(out, ".srccopy-0123456789abcdef")
for p in (H, H + "/myproj", H + "/.srccopy", H + "/.srccopy/srccopy-live", H + "/.uploads/%s" % T,
          H + "/.uploads/%s/other" % T, H + "/.uploads/git-xyz", H + "/.srccopy/../.srccopy/srccopy-0123456789abcdef",
          "C:/Users/Dev/proj/sub", "/home/dev/added/p", "/Volumes/USB/proj", "D:/x", "relative/.srccopy-0123456789abcdef"):
    assert tt(p) is None, p
state = os.path.join(og, "state")
def rec(key, path, owner):
    d = os.path.join(state, key); os.makedirs(os.path.join(d, "snap"), exist_ok=True)
    open(os.path.join(d, "snap", "files.before"), "w").close()
    open(os.path.join(d, "path"), "w").write(path + "\n")
    if owner is not None:
        open(os.path.join(d, "owner"), "w").write(owner + "\n")
k = lambda c: (c * 64)[:64]
gone = [H + "\\.srccopy\\srccopy-00000000000000b1",
        "C:/Users/Dev/sbom-output/.uploads/%s/extracted/proj" % T,
        H + "\\.uploads\\git-00000000000000b3\\repo",
        H + "\\.srccopy-00000000000000b4"]
rec(k("1"), gone[0], "bomlens-sib-dead")                                  # removed
rec(k("2"), gone[1], None)                                                # removed (no owner)
rec(k("3"), gone[2], "bomlens-sib-dead")                                  # removed
rec(k("4"), gone[3], "bomlens-sib-dead")                                  # removed (earlier layout)
kept = {
    "5": (H + "\\.srccopy\\srccopy-00000000000000aa", "bomlens-sib-dead"),       # tree there
    "6": (H + "\\.srccopy\\srccopy-00000000000000c6", "bomlens-sib-run-live"),   # container runs
    "7": (H + "\\.srccopy\\srccopy-00000000000000c7", "bomlens-sib-fail-x"),     # engine fails
    "8": (H + "\\.srccopy\\srccopy-00000000000000c8", "bomlens-sib-dead"),       # lock, new key
    "9": (H + "\\.srccopy\\srccopy-00000000000000c9", "bomlens-sib-dead"),       # lock, old key
    "a": (H + "\\.srccopy\\srccopy-00000000000000ca", "bad name;x"),             # unknown owner form
    "b": ("/Volumes/USB/proj", "bomlens-sib-dead"),                              # disk ejected
    "c": ("/media/dev/disk/proj", "bomlens-sib-dead"),
    "d": ("/mnt/e/proj", "bomlens-sib-dead"),
    "e": ("/home/dev/added/p", "bomlens-sib-dead"),                              # empty mount point
    "f": ("C:/Users/Dev/proj/renamed", "bomlens-sib-dead"),                      # renamed in the launch folder
    "5a": (H + "\\myproj", "bomlens-sib-dead"),                                  # a user folder in the results folder
    "5b": (H + "\\.uploads\\%s\\other" % T, "bomlens-sib-dead"),
}
for c, (path, owner) in kept.items():
    rec(k(c), path, owner)
os.mkdir(os.path.join(state, server.source_lock_key(kept["8"][0]) + ".lock"))
keys9 = server.guard_record_keys(kept["9"][0])
assert len(keys9) == 2
os.mkdir(os.path.join(state, keys9[1] + ".lock"))
os.symlink(os.path.join(state, k("1")), os.path.join(state, k("0")))             # a link
removed = server.sweep_orphan_guard_records()
left = sorted(n for n in os.listdir(state) if not n.endswith(".lock"))
assert sorted(removed) == sorted(gone), removed
assert left == sorted([k(c) for c in kept] + [k("0")]), left
for c in kept:
    assert os.path.isfile(os.path.join(state, k(c), "snap", "files.before")), c
os.environ["BOMLENS_STATE_DIR"] = os.path.join(og, "no-such")
assert server.sweep_orphan_guard_records() == []
PY
then
    pass "a record for one of the server's temporary trees that is gone and whose container does not run is removed; one for a user folder that is gone (a disk not plugged in, an empty mount point, a renamed folder) keeps its snapshot, as do a tree that is there, a lock of either key, a container that runs or cannot be asked about, and a link"
else
    fail "the sweep of records whose folder is gone"
fi

# prepare_guard_state itself: no guard-state folder or no host path runs
# nothing and sets nothing.
if python3 - "$ROOT_DIR" "$GP" <<'PY'
import os, sys
os.environ["BOMLENS_STATE_DIR"] = os.path.join(sys.argv[2], "no-such-state")
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
server.RUN_SCAN = "/nonexistent/run-scan"
env = {"SOURCE_ROOT_HOST": "/h/x"}
assert server.prepare_guard_state(env, print, lambda: False) is True and server.GUARD_PREPARED_ENV not in env
os.environ["BOMLENS_STATE_DIR"] = os.path.join(sys.argv[2], "state")
env = {}
assert server.prepare_guard_state(env, print, lambda: False) is True and env == {}
import hashlib
assert server.guard_record_keys("/h/x") == [server.source_lock_key("/h/x")] == [hashlib.sha256(b"/h/x").hexdigest()]
# A form the lock key normalizes: the normalized key first, then the old one.
assert server.guard_record_keys("C:\\Users\\Dev\\p\\") == [server.source_lock_key("c:/users/dev/p"),
                                                          hashlib.sha256(b"C:\\Users\\Dev\\p\\").hexdigest()]
PY
then
    pass "prepare_guard_state: no guard-state folder or no host path runs nothing"
else
    fail "prepare_guard_state without a guard-state folder or host path"
fi

# Ids are checked strictly; an unknown one is 404, and nothing reads a path.
bad_ok=1
for q in "id=..%2F..%2Fetc" "id=..%2Fout" "id=" "id=a%2Fb" "id=%00x"; do
    a=$(curl -s -o /dev/null -w '%{http_code}' "$BASE2/scan-attach?$q")
    c=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE2/scan-cancel?$q")
    [ "$a" = "400" ] && [ "$c" = "400" ] || { bad_ok=0; echo "    $q -> attach $a cancel $c"; }
done
[ "$bad_ok" = 1 ] && pass "/scan-attach and /scan-cancel refuse a malformed or traversal id with 400" \
    || fail "bad id not refused"
a=$(curl -s -o /dev/null -w '%{http_code}' "$BASE2/scan-attach?id=nosuch_1.0")
c=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE2/scan-cancel?id=nosuch_1.0")
[ "$a" = "404" ] && [ "$c" = "404" ] && pass "an id with no running scan answers 404" \
    || fail "unknown id" "attach $a cancel $c"
a=$(curl -s -o /dev/null -w '%{http_code}' -H "Origin: http://evil.example" "$BASE2/scan-attach?id=ended_1.0")
c=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Origin: http://evil.example" "$BASE2/scan-cancel?id=ended_1.0")
[ "$a" = "403" ] && [ "$c" = "403" ] && pass "a cross-site Origin cannot follow or cancel a scan" \
    || fail "cross-site attach/cancel" "attach $a cancel $c"

# The buffer is bounded: oldest lines go first and are counted, error events
# are still replayed, and a follower that falls too far behind is dropped
# instead of holding the scan up.
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" <<'PY'
import json, os, sys
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
server.SCAN_REPLAY_MAX_EVENTS = 10
server.SCAN_REPLAY_MAX_BYTES = 10_000
server.SCAN_ATTACH_QUEUE_MAX = 5
b = server._ScanBroadcast("x_1", {"project": "x", "version": "1", "startedAt": 1})
b.publish("error", json.dumps({"detail": "early", "key": None}))
f, _, _ = b.attach()
for i in range(30):
    b.publish("log", json.dumps("line %d" % i))
b.publish("progress", json.dumps({"percent": 10}))
b.publish("progress", json.dumps({"percent": 20}))
g, replay, dropped = b.attach()
assert dropped == 20, dropped
assert replay[0] == ("error", json.dumps({"detail": "early", "key": None})), replay[0]
assert [json.loads(p) for e, p in replay if e == "log"] == ["line %d" % i for i in range(20, 30)]
assert replay[-1] == ("progress", json.dumps({"percent": 20})), replay[-1]
# The first follower never drained its queue of 5: it is dropped, not waited on.
assert f.dropped and f not in b._followers
# Bytes cap as well as count.
server.SCAN_REPLAY_MAX_EVENTS = 1000
server.SCAN_REPLAY_MAX_BYTES = 200
for i in range(50):
    b.publish("log", json.dumps("y" * 30))
assert sum(len(p) for e, p in b._events) <= 200
b.detach(g)
# Owner gone and no follower: the grace starts; a cancel is granted once.
assert not b.should_stop(grace=0)
b.owner_gone()
assert b.should_stop(grace=0) and not b.should_stop(grace=60)
assert b.request_cancel() is True and b.request_cancel() is False and b.should_stop(grace=60)
# After done, a join gets the replay and no follower; cancel is refused.
b.publish("done", json.dumps({"ok": True}))
f2, replay2, _ = b.attach()
assert f2 is None and replay2[-1][0] == "done"
c = server._ScanBroadcast("y_1", {})
c.publish("done", json.dumps({"ok": True}))
assert c.request_cancel() is False
# A stream left without a done event gets one, so no follower waits forever.
e = server._ScanBroadcast("e_1", {})
fe, _, _ = e.attach()
e.finish("e_1")
assert json.loads(fe.events.get_nowait()[1])["ok"] is False
# Follower limit.
server.SCAN_ATTACH_MAX_CLIENTS = 2
d = server._ScanBroadcast("z_1", {})
assert d.attach() and d.attach() and d.attach() is None
# The grace setting is bounded and falls back on junk.
os.environ["X_GRACE"] = "99999"; assert server._bounded_int_env("X_GRACE", 30, 0, 600) == 600
os.environ["X_GRACE"] = "-5"; assert server._bounded_int_env("X_GRACE", 30, 0, 600) == 30
os.environ["X_GRACE"] = "7"; assert server._bounded_int_env("X_GRACE", 30, 0, 600) == 7
PY
then
    pass "scan replay buffer is bounded by count and bytes, keeps errors, drops a stalled follower"
else
    fail "scan replay buffer bounds"
fi

# A scan that prints nothing: the closed tab is still noticed within seconds
# (the watcher polls the connection), the scan stops, and the run folder with
# its partial artifact is removed.
echo silent > "$STUB_MODE_FILE"
rm -f "$STUB_HEARTBEAT"
curl -sN --max-time 2 "$BASE2/scan-stream?project=cancelsilent&version=1.0&source=current-dir" >/dev/null 2>&1 || true
sleep 6
hb1=$(wc -c < "$STUB_HEARTBEAT" 2>/dev/null || echo 0)
sleep 1.5
hb2=$(wc -c < "$STUB_HEARTBEAT" 2>/dev/null || echo 0)
if [ "$hb1" -gt 0 ] && [ "$hb1" = "$hb2" ]; then
    pass "client disconnect stops a scan that prints nothing"
else
    fail "a silent scan kept running after client disconnect" "heartbeat $hb1 -> $hb2"
fi
if [ ! -e "$OUT2/cancelsilent_1.0" ]; then
    pass "a cancelled scan leaves no result folder"
else
    fail "cancelled scan left its run folder" "$(ls -A "$OUT2/cancelsilent_1.0")"
fi

echo ok > "$STUB_MODE_FILE"
events=$(sse_events "project=demo2&version=1.0&source=current-dir&timestamp=true")
ts_dirs=$(find "$OUT2" -maxdepth 1 -type d -name 'demo2_1.0_[0-9]*-[0-9]*' | wc -l | tr -d ' ')
if [ "$ts_dirs" = "1" ] && compgen -G "$OUT2"/demo2_1.0_[0-9]*/demo2_1.0_bom.json >/dev/null; then
    pass "timestamp=true: run folder gets the _YYYYMMDD-HHMMSS suffix, file names keep the plain prefix"
else
    fail "timestamped run layout violated" "$(ls "$OUT2")"
fi
if echo "$events" | python3 -c "
import sys, json, re
evs = json.load(sys.stdin)
d = [e for e in evs if e['event'] == 'done'][0]['data']
assert re.fullmatch(r'demo2_1\.0_\d{8}-\d{6}', d['id']), d['id']
"; then
    pass "done event id carries the timestamped run id"
else
    fail "done id is not the timestamped run id" "$events"
fi

echo "== a model described from its declaration alone (source=ai-declare) =="
# The declaration is uploaded (kind=declaration), checked against the SBOM it
# would produce before the scan starts, and handed to the scanner as
# AI_DECLARATION_FILE with MODE=AIDECLARE. No Docker: this server has none.
echo ok > "$STUB_MODE_FILE"
FIX3D="$ROOT_DIR/tests/fixtures/spdx3"
echo "not a declaration" > "$WORK/decl.txt"
c=$(curl -s -o /dev/null -w '%{http_code}' -F "kind=declaration" -F "file=@$WORK/decl.txt" "$BASE2/upload?kind=declaration")
[ "$c" = "415" ] && pass "a declaration upload takes .json only (415)" || fail "declaration upload accepted a non-JSON file ($c)"
# This server runs without the library: the input is unavailable, not refused.
dtoken=$(curl -fsS -F "kind=declaration" -F "file=@$FIX3D/declaration-complete.json" "$BASE2/upload?kind=declaration" 2>/dev/null \
         | python3 -c "import sys,json;print(json.load(sys.stdin).get('token',''))" 2>/dev/null)
rm -f "$WORK/stub-env"
sse_events "project=decl&version=1.0&source=ai-declare&token=$dtoken" | grep -q "not available in this image" \
    && [ ! -f "$WORK/stub-env" ] && pass "without the scripts the declaration input says it is unavailable" \
    || fail "ai-declare without the library was not reported as unavailable"
curl -fsS "$BASE2/capabilities" | python3 -c "import json,sys; assert json.load(sys.stdin)['aiDeclare'] is False" 2>/dev/null \
    && pass "/capabilities reports aiDeclare false without the scripts" || fail "aiDeclare capability"
# A third server with the library, same stub scanner.
PORT3=$((PORT + 2)); BASE3="http://127.0.0.1:${PORT3}"; OUT3="$WORK/out3"; mkdir -p "$OUT3"
SBOM_OUTPUT_DIR="$OUT3" UI_PORT="$PORT3" SBOM_RUN_SCAN="$WORK/bin/run-scan" SBOM_DOCKER_SOCK="$WORK/no-such.sock" \
    STUB_MODE_FILE="$STUB_MODE_FILE" STUB_HEARTBEAT="$STUB_HEARTBEAT" STUB_ENV_FILE="$WORK/stub-env" \
    python3 "$SERVER" > "$WORK/server3.log" 2>&1 &
SRV3_PID=$!
trap 'kill "$SRV3_PID" 2>/dev/null; cleanup2; cleanup' EXIT
for _ in $(seq 1 30); do curl -fsS "$BASE3/capabilities" >/dev/null 2>&1 && break; sleep 0.3; done
sse3() { curl -sN "$BASE3/scan-stream?$1"; }
up3() { curl -fsS -F "kind=declaration" -F "file=@$1" "$BASE3/upload?kind=declaration" 2>/dev/null \
        | python3 -c "import sys,json;print(json.load(sys.stdin).get('token',''))" 2>/dev/null; }
rm -f "$WORK/stub-env"
sse3 "project=decl&version=1.0&source=ai-declare&token=$(up3 "$FIX3D/declaration-complete.json")" >/dev/null
if [ "$(sed -n 's/^MODE=//p' "$WORK/stub-env")" = "AIDECLARE" ] \
   && grep -q '^AI_DECLARATION_FILE=.*declaration-complete\.json$' "$WORK/stub-env"; then
    pass "source=ai-declare -> MODE=AIDECLARE with the uploaded declaration"
else
    fail "ai-declare did not route to AIDECLARE" "$(cat "$WORK/stub-env" 2>/dev/null; tail -3 "$WORK/server3.log")"
fi
echo '{"schema":"bomlens-ai-declaration/1","model":{"license":"my own terms"}}' > "$WORK/bad-decl.json"
rm -f "$WORK/stub-env"
events=$(sse3 "project=decl&version=1.0&source=ai-declare&token=$(up3 "$WORK/bad-decl.json")")
if echo "$events" | grep -q "The AI declaration was refused" && echo "$events" | grep -q "license" \
   && [ ! -f "$WORK/stub-env" ]; then
    pass "a refused declaration is answered with its reasons before any scan"
else
    fail "a refused declaration reached the scanner" "$events"
fi
curl -fsS "$BASE3/capabilities" | python3 -c "import json,sys; assert json.load(sys.stdin)['aiDeclare'] is True" 2>/dev/null \
    && pass "/capabilities reports aiDeclare with the scripts" || fail "aiDeclare capability true"
# The same check, asked while the questions are still open.
chk() { curl -s -o "$WORK/chk.out" -w '%{http_code}' -X POST -H "Content-Type: application/json" \
        --data-binary "@$1" "$BASE3/ai-declaration-check?$2"; }
[ "$(chk "$FIX3D/declaration-complete.json" "project=decl&version=1.0")" = "200" ] \
    && pass "/ai-declaration-check accepts a declaration that fits" || fail "/ai-declaration-check valid" "$(cat "$WORK/chk.out")"
[ "$(chk "$WORK/bad-decl.json" "project=decl&version=1.0")" = "422" ] \
    && python3 -c "import json,sys; r=json.load(open(sys.argv[1]))['reasons']; assert any('license' in x for x in r), r" "$WORK/chk.out" 2>/dev/null \
    && pass "/ai-declaration-check answers 422 with the reasons" || fail "/ai-declaration-check refused" "$(cat "$WORK/chk.out")"
echo '{"model":{"baseModels":5}}' > "$WORK/odd-decl.json"
[ "$(chk "$WORK/odd-decl.json" "project=decl&version=1.0")" = "422" ] \
    && grep -q "expected a list" "$WORK/chk.out" && ! grep -q "Traceback\|TypeError" "$WORK/chk.out" \
    && pass "a malformed declaration is refused with a reason, never a traceback" || fail "odd declaration" "$(cat "$WORK/chk.out")"
[ "$(chk "$FIX3D/declaration-complete.json" "project=&version=1.0")" = "400" ] \
    && pass "/ai-declaration-check needs a project and version" || fail "/ai-declaration-check without project"
[ "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Origin: http://evil.example" -H "Content-Type: application/json" -d '{}' "$BASE3/ai-declaration-check?project=a&version=1")" = "403" ] \
    && pass "/ai-declaration-check checks the Origin (403)" || fail "/ai-declaration-check cross-site"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Content-Type: application/json" --data-binary "@$FIX3D/declaration-complete.json" "$BASE2/ai-declaration-check?project=a&version=1")
[ "$code" = "503" ] && pass "/ai-declaration-check without the scripts is 503" || fail "/ai-declaration-check no lib returned $code"
kill "$SRV3_PID" 2>/dev/null
trap 'cleanup2; cleanup' EXIT

echo "== model upload: the file is read where it lies, as MODELFILE =="
# The one AI input that needs no image and no network: the scan runs in this
# container, so the mode has to arrive with the uploaded file's own path.
echo ok > "$STUB_MODE_FILE"
printf 'GGUF\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00' \
    > "$WORK/w.gguf"
mtoken=$(curl -fsS -F "kind=model" -F "file=@$WORK/w.gguf" "$BASE2/upload?kind=model" 2>/dev/null \
         | python3 -c "import sys,json;print(json.load(sys.stdin).get('token',''))" 2>/dev/null)
rm -f "$WORK/stub-env"
sse_events "project=mdl&version=1.0&source=model-upload&token=$mtoken" >/dev/null
if [ "$(sed -n 's/^MODE=//p' "$WORK/stub-env")" = "MODELFILE" ] \
   && grep -q '^TARGET_FILE=.*\.gguf$' "$WORK/stub-env"; then
    pass "model-upload -> MODE=MODELFILE with TARGET_FILE"
else
    fail "model upload did not route to MODELFILE" "$(cat "$WORK/stub-env")"
fi
# A REAL scan launch (not a test manually poking _active_upload_tokens) must
# both claim the token while it runs and release + clean it up once the SSE
# stream reaches its "done" event -- the finally block's own contract, now
# reordered (rmtree before the active-tracking discard) and exercised here
# through the actual HTTP path, not just called as a bare function.
if [ ! -d "$OUT2/.uploads/$mtoken" ]; then
    pass "a real scan-stream consumes and cleans up its upload token's directory"
else
    fail "upload token directory survived a completed real scan" "$OUT2/.uploads/$mtoken"
fi
# The usage scenario tailors the risk verdict for a model file exactly as it
# does for a model named on HuggingFace. Uploaded again: a scan consumes the
# upload, so replaying the first token would fail before reaching the env.
mtoken2=$(curl -fsS -F "kind=model" -F "file=@$WORK/w.gguf" "$BASE2/upload?kind=model" 2>/dev/null \
          | python3 -c "import sys,json;print(json.load(sys.stdin).get('token',''))" 2>/dev/null)
rm -f "$WORK/stub-env"
sse_events "project=mdl&version=1.0&source=model-upload&token=$mtoken2&usage=product" >/dev/null
if [ "$(sed -n 's/^AI_USAGE_CONTEXT=//p' "$WORK/stub-env")" = "product" ]; then
    pass "usage scenario reaches a model-file scan"
else
    fail "usage not forwarded for model-upload" "$(cat "$WORK/stub-env")"
fi

echo "== an upload actively feeding a RUNNING scan survives even a far-expired TTL =="
# The earlier "cleaned up after a completed scan" check above cannot tell
# active-tracking apart from the pre-existing finally-block rmtree -- both
# leave an empty directory once the scan is done either way. This proves the
# actual claim: while the scan is still running (hang mode, real heartbeat),
# age the upload dir on disk past even this server's 24h default TTL, then
# hit /scans (the real sweep, in the real server process) and check the
# directory is still there specifically because _active_upload_tokens says so
# -- not because the TTL happened not to have elapsed yet.
echo hang > "$STUB_MODE_FILE"
rm -f "$STUB_HEARTBEAT"
htoken=$(curl -fsS -F "kind=model" -F "file=@$WORK/w.gguf" "$BASE2/upload?kind=model" 2>/dev/null \
         | python3 -c "import sys,json;print(json.load(sys.stdin).get('token',''))" 2>/dev/null)
curl -sN --max-time 10 "$BASE2/scan-stream?project=hangup&version=1.0&source=model-upload&token=$htoken" \
    >/dev/null 2>&1 &
hang_curl_pid=$!
hb_seen=0
for _ in $(seq 1 30); do
    [ -s "$STUB_HEARTBEAT" ] && { hb_seen=1; break; }
    sleep 0.1
done
if [ "$hb_seen" = 1 ]; then
    python3 - "$OUT2/.uploads/$htoken" <<'PY'
import os, sys, time
os.utime(sys.argv[1], (time.time() - 30 * 3600, time.time() - 30 * 3600))
PY
    curl -fsS "$BASE2/scans" >/dev/null 2>&1
    if [ -d "$OUT2/.uploads/$htoken" ]; then
        pass "an upload token claimed by a running scan is not swept, even 30h past the TTL"
    else
        fail "a running scan's own upload directory was swept out from under it"
    fi
else
    fail "hang-mode scan never started (no heartbeat) -- could not exercise this check"
fi
kill "$hang_curl_pid" 2>/dev/null
wait "$hang_curl_pid" 2>/dev/null
echo ok > "$STUB_MODE_FILE"

echo "== package upload: extension decides the scan mode =="
# jar and OS packages are read as a file (BINARY); a wheel carries no manifest
# syft reads from the file itself, so it is unpacked and scanned as a directory.
echo ok > "$STUB_MODE_FILE"
: > "$WORK/lib2.jar"
jtoken=$(curl -fsS -F "kind=package" -F "file=@$WORK/lib2.jar" "$BASE2/upload?kind=package" 2>/dev/null \
         | python3 -c "import sys,json;print(json.load(sys.stdin).get('token',''))" 2>/dev/null)
rm -f "$WORK/stub-env"
sse_events "project=pkg&version=1.0&source=package-upload&token=$jtoken" >/dev/null
if [ "$(sed -n 's/^MODE=//p' "$WORK/stub-env")" = "BINARY" ] \
   && grep -q '^TARGET_FILE=.*\.jar$' "$WORK/stub-env"; then
    pass "package-upload (.jar) -> MODE=BINARY with TARGET_FILE"
else
    fail "jar did not route to BINARY" "$(cat "$WORK/stub-env")"
fi

python3 - "$WORK/pkg.whl" <<'WHL'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as z:
    z.writestr("demo-1.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: demo\nVersion: 1.0\n")
WHL
wtoken=$(curl -fsS -F "kind=package" -F "file=@$WORK/pkg.whl" "$BASE2/upload?kind=package" 2>/dev/null \
         | python3 -c "import sys,json;print(json.load(sys.stdin).get('token',''))" 2>/dev/null)
rm -f "$WORK/stub-env"
sse_events "project=whl&version=1.0&source=package-upload&token=$wtoken" >/dev/null
if [ "$(sed -n 's/^MODE=//p' "$WORK/stub-env")" = "ROOTFS" ] \
   && [ -n "$(sed -n 's/^TARGET_DIR=//p' "$WORK/stub-env")" ]; then
    pass "package-upload (.whl) -> unpacked, MODE=ROOTFS with TARGET_DIR"
else
    fail "wheel did not route to ROOTFS" "$(cat "$WORK/stub-env")"
fi
# Counted by the stub while the scan ran; the extracted tree is cleaned up
# afterwards, so checking here would always see an empty directory.
if [ "$(sed -n 's/^TARGET_DIR_FILES=//p' "$WORK/stub-env")" -gt 0 ] 2>/dev/null; then
    pass "wheel contents were extracted before the directory scan"
else
    fail "wheel was not extracted" "$(cat "$WORK/stub-env")"
fi

echo "== detection: the form's choice reaches the scan env as one of two literals =="
echo ok > "$STUB_MODE_FILE"
rm -f "$WORK/stub-env"
sse_events "project=det1&version=1.0&source=current-dir&detection=build" >/dev/null
d1="$(sed -n 's/^DETECTION=//p' "$WORK/stub-env")"
rm -f "$WORK/stub-env"
sse_events "project=det2&version=1.0&source=current-dir" >/dev/null
d2="$(sed -n 's/^DETECTION=//p' "$WORK/stub-env")"
rm -f "$WORK/stub-env"
sse_events "project=det3&version=1.0&source=current-dir&detection=static;rm" >/dev/null
d3="$(sed -n 's/^DETECTION=//p' "$WORK/stub-env")"
if [ "$d1" = build ] && [ "$d2" = auto ] && [ "$d3" = auto ]; then
    pass "detection=build -> DETECTION=build; omitted or anything else -> auto"
else
    fail "detection did not map to the scan env" "build=$d1 omitted=$d2 other=$d3"
fi
echo "== build tool: the form's choice reaches the scan env as one of three literals =="
bt_env() {
    rm -f "$WORK/stub-env"
    sse_events "project=bt$1&version=1.0&source=current-dir$2" >/dev/null
    sed -n 's/^BOMLENS_BUILD_TOOL=//p' "$WORK/stub-env"
}
b1="$(bt_env 1 '&build_tool=maven')"; b2="$(bt_env 2 '&build_tool=gradle')"
b3="$(bt_env 3 '&build_tool=auto')"; b4="$(bt_env 4 '')"
if [ "$b1" = maven ] && [ "$b2" = gradle ] && [ "$b3" = auto ] && [ "$b4" = auto ]; then
    pass "build_tool=maven|gradle|auto (or omitted) -> BOMLENS_BUILD_TOOL"
else
    fail "build_tool did not map to the scan env" "maven=$b1 gradle=$b2 auto=$b3 omitted=$b4"
fi
bt_code=$(curl -s -o "$WORK/bt-400" -w '%{http_code}' --get --data-urlencode "project=btbad" --data-urlencode "version=1.0" --data-urlencode "source=current-dir" --data-urlencode "build_tool=ant;rm" "$BASE2/scan-stream")
if [ "$bt_code" = 400 ] && grep -q "invalid build_tool" "$WORK/bt-400"; then
    pass "an unknown build_tool is rejected with HTTP 400 and a clear message"
else
    fail "unknown build_tool answered $bt_code" "$(cat "$WORK/bt-400")"
fi
det_cfg="$(python3 -c "import json,glob;print(json.load(open(glob.glob('$OUT2/det1_1.0/.scanmeta.json')[0])).get('detection',''))" 2>/dev/null)"
[ "$det_cfg" = build ] \
    && pass "the scan's recorded settings keep detection=build, so a re-scan refills the toggle" \
    || fail "scanmeta detection: '$det_cfg'"

echo "== license: the outbound license reaches the scan env, and only when given =="
echo ok > "$STUB_MODE_FILE"
rm -f "$WORK/stub-env"
sse_events "project=lic1&version=1.0&source=current-dir&license=Apache-2.0" >/dev/null
if [ "$(sed -n 's/^PROJECT_LICENSE=//p' "$WORK/stub-env")" = "Apache-2.0" ]; then
    pass "license=Apache-2.0 -> PROJECT_LICENSE in the run-scan env"
else
    fail "outbound license did not reach the scan env" "$(cat "$WORK/stub-env")"
fi
# Omitted -> empty, which is what leaves the conflict check off. An empty value
# must not become some default, or every scan would claim an outbound license.
rm -f "$WORK/stub-env"
sse_events "project=lic2&version=1.0&source=current-dir" >/dev/null
if [ -z "$(sed -n 's/^PROJECT_LICENSE=//p' "$WORK/stub-env")" ]; then
    pass "no license param -> PROJECT_LICENSE stays empty (conflict check off)"
else
    fail "PROJECT_LICENSE was set without a license param" "$(cat "$WORK/stub-env")"
fi

echo "== sbom_author: the SBOM author reaches the scan env verbatim, and only when given =="
# URL-encode via Python (comma/space/parens/ampersand/Korean all need it; the
# ampersand especially, or it would be read as a second query parameter).
urlenc() { python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$1"; }
rm -f "$WORK/stub-env"
sse_events "project=auth1&version=1.0&source=current-dir&sbom_author=$(urlenc "ACME Corp")" >/dev/null
if [ "$(sed -n 's/^SBOM_AUTHOR=//p' "$WORK/stub-env")" = "ACME Corp" ]; then
    pass "sbom_author=ACME Corp -> SBOM_AUTHOR in the run-scan env"
else
    fail "SBOM author did not reach the scan env" "$(cat "$WORK/stub-env")"
fi
rm -f "$WORK/stub-env"
sse_events "project=auth2&version=1.0&source=current-dir" >/dev/null
if [ -z "$(sed -n 's/^SBOM_AUTHOR=//p' "$WORK/stub-env")" ]; then
    pass "no sbom_author param -> SBOM_AUTHOR stays empty (left out of the SBOM)"
else
    fail "SBOM_AUTHOR was set without a sbom_author param" "$(cat "$WORK/stub-env")"
fi
# This path (the in-process scan) is a subprocess env var, not a docker-run
# argv or a shell command line, so a legal entity name reaches it byte for
# byte -- no comma/parens/ampersand stripping, matching --sbom-author on the
# CLI (see stamp-document-metadata.sh's jq --arg, and bomlens.sh's own
# printf %q path, both verified end to end for the same two values below).
rm -f "$WORK/stub-env"
sse_events "project=auth3&version=1.0&source=current-dir&sbom_author=$(urlenc 'SK Telecom Co., Ltd.')" >/dev/null
if [ "$(sed -n 's/^SBOM_AUTHOR=//p' "$WORK/stub-env")" = "SK Telecom Co., Ltd." ]; then
    pass "a legal-entity name with a comma reaches SBOM_AUTHOR unchanged"
else
    fail "SK Telecom Co., Ltd. was mangled" "$(cat "$WORK/stub-env")"
fi
rm -f "$WORK/stub-env"
sse_events "project=auth4&version=1.0&source=current-dir&sbom_author=$(urlenc '(주)에스케이 & 파트너스')" >/dev/null
if [ "$(sed -n 's/^SBOM_AUTHOR=//p' "$WORK/stub-env")" = "(주)에스케이 & 파트너스" ]; then
    pass "a Korean legal-entity name with parens/ampersand reaches SBOM_AUTHOR unchanged"
else
    fail "(주)에스케이 & 파트너스 was mangled" "$(cat "$WORK/stub-env")"
fi

echo "== supplier: the product supplier reaches the scan env as one line, and only when given =="
rm -f "$WORK/stub-env"
sse_events "project=sup1&version=1.0&source=current-dir&supplier=$(urlenc 'SK Telecom Co., Ltd. <https://www.sktelecom.com>')" >/dev/null
if [ "$(sed -n 's/^PRODUCT_SUPPLIER=//p' "$WORK/stub-env")" = "SK Telecom Co., Ltd. <https://www.sktelecom.com>" ]; then
    pass "supplier=Name <url> -> PRODUCT_SUPPLIER in the run-scan env unchanged"
else
    fail "the product supplier did not reach the scan env" "$(cat "$WORK/stub-env")"
fi
rm -f "$WORK/stub-env"
sse_events "project=sup2&version=1.0&source=current-dir" >/dev/null
if grep -q '^PRODUCT_SUPPLIER=$' "$WORK/stub-env" 2>/dev/null; then
    pass "no supplier param -> PRODUCT_SUPPLIER stays empty (no supplier written)"
else
    fail "PRODUCT_SUPPLIER was set without a supplier param" "$(cat "$WORK/stub-env")"
fi
rm -f "$WORK/stub-env"
sse_events "project=sup3&version=1.0&source=current-dir&supplier=$(urlenc '   ')" >/dev/null
if grep -q '^PRODUCT_SUPPLIER=$' "$WORK/stub-env" 2>/dev/null; then
    pass "a whitespace-only supplier -> PRODUCT_SUPPLIER stays empty"
else
    fail "a whitespace-only supplier was forwarded" "$(cat "$WORK/stub-env")"
fi
# A newline would otherwise split the stub's KEY=value line (and put a second
# line into the SBOM's supplier name); control characters become spaces, for
# the SBOM author too.
rm -f "$WORK/stub-env"
sse_events "project=sup4&version=1.0&source=current-dir&supplier=$(urlenc $'ACME\nCorp\t<sbom@acme.example>\r')&sbom_author=$(urlenc $'Jane\nDoe')" >/dev/null
if [ "$(sed -n 's/^PRODUCT_SUPPLIER=//p' "$WORK/stub-env")" = "ACME Corp <sbom@acme.example>" ] \
   && [ "$(sed -n 's/^SBOM_AUTHOR=//p' "$WORK/stub-env")" = "Jane Doe" ] \
   && [ "$(grep -c '^Corp' "$WORK/stub-env")" = "0" ] && [ "$(grep -c '^Doe' "$WORK/stub-env")" = "0" ]; then
    pass "control characters in supplier and sbom_author become spaces (one line each)"
else
    fail "a control character reached PRODUCT_SUPPLIER or SBOM_AUTHOR" "$(cat "$WORK/stub-env")"
fi
rm -f "$WORK/stub-env"
sse_events "project=sup5&version=1.0&source=current-dir&supplier=$(python3 -c 'print("x"*400)')" >/dev/null
if [ "$(sed -n 's/^PRODUCT_SUPPLIER=//p' "$WORK/stub-env" | tr -d '\n' | wc -c | tr -d ' ')" = "256" ]; then
    pass "a 400-character supplier is cut to 256 characters"
else
    fail "the supplier length cap did not hold" "$(cat "$WORK/stub-env")"
fi

echo "== no_components: a source scan leaves sbom-declared.cdx.json unread, and only when asked =="
echo ok > "$STUB_MODE_FILE"
rm -f "$WORK/stub-env"
events=$(sse_events "project=nc1&version=1.0&source=current-dir&no_components=true")
if grep -qx 'DECLARED_COMPONENTS_SKIP=1' "$WORK/stub-env" && echo "$events" | python3 -c "
import sys, json
d = [e for e in json.load(sys.stdin) if e['event'] == 'done'][0]['data']
assert d['ok'] is True and d['scanConfig']['noComponents'] is True, d['scanConfig']
"; then
    pass "no_components=true -> DECLARED_COMPONENTS_SKIP=1, recorded for a re-scan"
else
    fail "no_components did not reach the scan env" "$(cat "$WORK/stub-env" 2>/dev/null)"
fi
rm -f "$WORK/stub-env"
sse_events "project=nc2&version=1.0&source=current-dir" >/dev/null
if grep -qx 'DECLARED_COMPONENTS_SKIP=' "$WORK/stub-env" \
   && [ "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("noComponents"))' "$OUT2/nc2_1.0/.scanmeta.json")" = "False" ]; then
    pass "without no_components the declaration file is read (DECLARED_COMPONENTS_SKIP empty)"
else
    fail "DECLARED_COMPONENTS_SKIP set without no_components" "$(cat "$WORK/stub-env" 2>/dev/null)"
fi

echo "== Yocto build directory: sbom-declared.cdx.json at its root is handed to the scan =="
DECL_JSON='{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"application","name":"busybox","properties":[{"name":"bomlens:origin","value":"third-party"},{"name":"bomlens:yocto-recipe","value":"busybox"}]}]}'
printf '%s' "$DECL_JSON" > "$YOCTOROOT/sbom-declared.cdx.json"
rm -f "$WORK/stub-env"
# The stub writes an SBOM holding declared components, as the scanner would.
echo declared-ok > "$STUB_MODE_FILE"
yev=$(sse_events "project=ydecl&version=1.0&source=rootfs-dir&target=$YOCTOROOT")
if grep -q '^DECLARED_COMPONENTS_FILES=/.*/out2/ydecl_1\.0/\.declared-components\.cdx\.json$' "$WORK/stub-env" \
   && grep -qx 'DECLARED_COMPONENTS_LABELS=sbom-declared.cdx.json (at the root of the scanned folder)' "$WORK/stub-env" \
   && grep -qxF "DECLARED_FILE_CONTENT=$DECL_JSON" "$WORK/stub-env" \
   && grep -qx 'DECLARED_FILE_MODE=0o600' "$WORK/stub-env" \
   && grep -qx 'MODE=ANALYZE' "$WORK/stub-env" \
   && echo "$yev" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
assert any('Declared components' in str(e['data']) for e in evs if e['event'] == 'log'), evs
assert [e for e in evs if e['event'] == 'done'][0]['data']['ok'] is True, evs
"; then
    pass "the build directory's declaration file reaches the scan as a copy in the run folder, with its label"
else
    fail "the Yocto declaration file was not handed to the scan" "$(cat "$WORK/stub-env" 2>/dev/null)"
fi
if [ ! -e "$OUT2/ydecl_1.0/.declared-components.cdx.json" ] && echo "$yev" | python3 -c "
import sys, json
d = [e for e in json.load(sys.stdin) if e['event'] == 'done'][0]['data']
assert not [r for r in d['results'] if r['name'].startswith('.')], d['results']
"; then
    pass "the copy is removed once the scan ends and is never listed"
else
    fail "the declaration copy was left behind or listed" "$(ls -A "$OUT2/ydecl_1.0")"
fi
# A scanner that ignored the file (an older image) leaves no declared component:
# the scan fails instead of passing as one that applied the declaration.
echo ok > "$STUB_MODE_FILE"
yev=$(sse_events "project=ydecl7&version=1.0&source=rootfs-dir&target=$YOCTOROOT")
if echo "$yev" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
errs = [e['data']['detail'] for e in evs if e['event'] == 'error']
assert errs and 'was not applied' in errs[0], evs
assert [e for e in evs if e['event'] == 'done'][0]['data']['ok'] is False, evs
"; then
    pass "a declaration the scan did not apply fails the scan"
else
    fail "an unapplied declaration passed as ok" "$yev"
fi
rm -f "$WORK/stub-env"
yev=$(sse_events "project=ydecl2&version=1.0&source=rootfs-dir&target=$YOCTOROOT&no_components=true")
if grep -qx 'DECLARED_COMPONENTS_FILES=' "$WORK/stub-env" && grep -qx 'DECLARED_COMPONENTS_SKIP=' "$WORK/stub-env" \
   && echo "$yev" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
assert any('is not read' in str(e['data']) for e in evs if e['event'] == 'log'), evs
"; then
    pass "no_components=true leaves the build directory's declaration file unread, and says so"
else
    fail "no_components on a Yocto build directory" "$(cat "$WORK/stub-env" 2>/dev/null)"
fi
rm -f "$YOCTOROOT/sbom-declared.cdx.json"
echo '{}' > "$WORK/elsewhere.json"
ln -s "$WORK/elsewhere.json" "$YOCTOROOT/sbom-declared.cdx.json"
rm -f "$WORK/stub-env"
yev=$(sse_events "project=ydecl3&version=1.0&source=rootfs-dir&target=$YOCTOROOT")
if [ ! -f "$WORK/stub-env" ] && echo "$yev" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
errs = [e['data']['detail'] for e in evs if e['event'] == 'error']
assert errs and 'symbolic link' in errs[0], evs
assert [e for e in evs if e['event'] == 'done'][0]['data']['ok'] is False, evs
"; then
    pass "a symbolic link in place of the declaration file is not followed; the scan stops and says why"
else
    fail "a symlinked declaration file was followed or not reported" "$yev"
fi
rm -f "$YOCTOROOT/sbom-declared.cdx.json"
mkdir "$YOCTOROOT/sbom-declared.cdx.json"
yev=$(sse_events "project=ydecl6&version=1.0&source=rootfs-dir&target=$YOCTOROOT")
if echo "$yev" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
errs = [e['data']['detail'] for e in evs if e['event'] == 'error']
assert errs and 'not a regular file' in errs[0], evs
"; then
    pass "a folder named sbom-declared.cdx.json is not read; the scan stops and says why"
else
    fail "a folder in place of the declaration file" "$yev"
fi
rmdir "$YOCTOROOT/sbom-declared.cdx.json"
printf '%s' "$DECL_JSON" > "$WORK/declared-elsewhere.json"
ln "$WORK/declared-elsewhere.json" "$YOCTOROOT/sbom-declared.cdx.json"
yev=$(sse_events "project=ydecl8&version=1.0&source=rootfs-dir&target=$YOCTOROOT")
if echo "$yev" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
errs = [e['data']['detail'] for e in evs if e['event'] == 'error']
assert errs and 'hard link' in errs[0], evs
"; then
    pass "a hard link in place of the declaration file is not read; the scan stops and says why"
else
    fail "a hard-linked declaration file was read" "$yev"
fi
rm -f "$YOCTOROOT/sbom-declared.cdx.json"
rm -f "$WORK/stub-env"
sse_events "project=ydecl4&version=1.0&source=rootfs-dir&target=$YOCTOROOT" >/dev/null
if grep -qx 'DECLARED_COMPONENTS_FILES=' "$WORK/stub-env"; then
    pass "a build directory without the file scans without a declaration"
else
    fail "a declaration was handed over with no file present" "$(cat "$WORK/stub-env" 2>/dev/null)"
fi
rm -f "$WORK/stub-env"
sse_events "project=ydecl5&version=1.0&source=current-dir" >/dev/null
if grep -qx 'DECLARED_COMPONENTS_FILES=' "$WORK/stub-env"; then
    pass "the server's own DECLARED_COMPONENTS_* environment never reaches a scan"
else
    fail "DECLARED_COMPONENTS_FILES leaked from the server environment" "$(cat "$WORK/stub-env" 2>/dev/null)"
fi

echo "== a refused declaration file: done names the refused SBOM and the reasons =="
echo declared-refused > "$STUB_MODE_FILE"
events=$(sse_events "project=refd&version=1.0&source=current-dir")
if echo "$events" | python3 -c "
import sys, json
d = [e for e in json.load(sys.stdin) if e['event'] == 'done'][0]['data']
assert d['ok'] is False, d
r = d['declarationRefused']
assert r['file'] == 'refd_1.0_bom.refused.json', r
assert len(r['reasons']) == 3, r
# The hash the build output really has is shown, not masked.
assert r['reasons'][2].endswith('(the file has aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa)'), r
assert r['reasons'][0].startswith('sbom-declared.cdx.json (at the scan target root): component'), r
assert 'bomlens:origin is missing' in r['reasons'][1], r
assert any(f['name'] == 'refd_1.0_bom.refused.json' for f in d['results']), d['results']
assert 'refused' in (d['errorMessage'] or ''), d['errorMessage']
"; then
    pass "declarationRefused carries the refused SBOM's name and each reason; the file is listed"
else
    fail "refused declaration not reported" "$events"
fi
if [ "$(curl -s -o /dev/null -w '%{http_code}' "$BASE2/file?id=refd_1.0&name=refd_1.0_bom.refused.json")" = "200" ]; then
    pass "the refused SBOM is served by /file"
else
    fail "/file does not serve the refused SBOM"
fi
if curl -s "$BASE2/scan?id=refd_1.0" | python3 -c "
import sys, json
d = json.load(sys.stdin)
assert d['ok'] is False and d['sbom'] is None, d
assert d['declarationRefused']['file'] == 'refd_1.0_bom.refused.json', d
assert len(d['declarationRefused']['reasons']) == 3, d
assert 'declarationRefused' not in d['scanConfig'], d['scanConfig']
# No SBOM to name it: the header reads the project and version from here.
assert d['scanConfig']['project'] == 'refd' and d['scanConfig']['version'] == '1.0', d['scanConfig']
assert 'refused' in (d['errorMessage'] or ''), d
" && curl -s "$BASE2/scans" | python3 -c "
import sys, json
rows = [r for r in json.load(sys.stdin) if r['id'] == 'refd_1.0']
assert rows and rows[0]['refused'] is True and rows[0]['project'] == 'refd', rows
"; then
    pass "a refused run reopens with its refusal and is listed in recent scans"
else
    fail "a refused run cannot be reopened" "$(curl -s "$BASE2/scan?id=refd_1.0")"
fi
echo fail > "$STUB_MODE_FILE"
events=$(sse_events "project=refd&version=1.0&source=current-dir")
if [ ! -e "$OUT2/refd_1.0/refd_1.0_bom.refused.json" ] && echo "$events" | python3 -c "
import sys, json
d = [e for e in json.load(sys.stdin) if e['event'] == 'done'][0]['data']
assert d['ok'] is False and d['declarationRefused'] is None, d
"; then
    pass "an earlier run's refused SBOM is removed, so a later failure is not reported as a refusal"
else
    fail "a stale _bom.refused.json was taken for this run's refusal" "$events"
fi
echo declared-error > "$STUB_MODE_FILE"
events=$(sse_events "project=refd3&version=1.0&source=current-dir")
if echo "$events" | python3 -c "
import sys, json
d = [e for e in json.load(sys.stdin) if e['event'] == 'done'][0]['data']
assert d['declarationRefused'] == {'file': 'refd3_1.0_bom.refused.json', 'reasons': []}, d
assert 'could not be added' in (d['errorMessage'] or ''), d
"; then
    pass "a declaration step that failed without reasons still names the kept SBOM, with the error message"
else
    fail "declaration step failure without reasons" "$events"
fi
echo fail > "$STUB_MODE_FILE"
events=$(sse_events "project=refd2&version=1.0&source=current-dir")
if echo "$events" | python3 -c "
import sys, json
d = [e for e in json.load(sys.stdin) if e['event'] == 'done'][0]['data']
assert d['ok'] is False and d['declarationRefused'] is None, d
"; then
    pass "any other failure has declarationRefused null"
else
    fail "declarationRefused set on an unrelated failure" "$events"
fi

echo "== declared components carry their origin in the component list =="
echo declared-ok > "$STUB_MODE_FILE"
events=$(sse_events "project=dorg&version=1.0&source=current-dir")
if echo "$events" | python3 -c "
import sys, json
d = [e for e in json.load(sys.stdin) if e['event'] == 'done'][0]['data']
rows = {r['name']: r for r in d['sbom']['componentList']}
assert rows['fw-app'].get('declaredOrigin') == 'first-party', rows['fw-app']
assert rows['hal'].get('declaredOrigin') == 'third-party', rows['hal']
# bomlens:origin without bomlens:declared is not a declared component.
assert 'declaredOrigin' not in rows['zlib'], rows['zlib']
"; then
    pass "declaredOrigin is first-party/third-party on declared rows only"
else
    fail "declaredOrigin missing or wrong" "$events"
fi
echo ok > "$STUB_MODE_FILE"

echo "== spec_version: the CycloneDX version reaches the scan env as 1.6 or 1.7, anything else is a 400 =="
rm -f "$WORK/stub-env"
sse_events "project=sv1&version=1.0&source=current-dir&spec_version=1.7" >/dev/null
if grep -q '^CYCLONEDX_SPEC_VERSION=1.7$' "$WORK/stub-env" 2>/dev/null; then
    pass "spec_version=1.7 -> CYCLONEDX_SPEC_VERSION=1.7 in the run-scan env"
else
    fail "spec_version=1.7 did not reach the scan env" "$(cat "$WORK/stub-env" 2>&1)"
fi
if [ "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("specVersion"))' "$OUT2/sv1_1.0/.scanmeta.json" 2>/dev/null)" = "1.7" ]; then
    pass "the scan config records specVersion 1.7 for a re-scan"
else
    fail "scan config specVersion" "$(cat "$OUT2/sv1_1.0/.scanmeta.json" 2>&1)"
fi
rm -f "$WORK/stub-env"
sse_events "project=sv2&version=1.0&source=current-dir" >/dev/null
if grep -q '^CYCLONEDX_SPEC_VERSION=1.6$' "$WORK/stub-env" 2>/dev/null; then
    pass "no spec_version param -> CYCLONEDX_SPEC_VERSION=1.6 (the default)"
else
    fail "default spec version not set" "$(cat "$WORK/stub-env" 2>&1)"
fi
rm -f "$WORK/stub-env"
for bad in 1.5 2.0 "1.7%3B%20rm%20-rf%20%2F"; do
    code=$(curl -s -o "$WORK/sv-400" -w '%{http_code}' \
        "$BASE2/scan-stream?project=sv3&version=1.0&source=current-dir&spec_version=$bad")
    if [ "$code" = "400" ] && python3 -c "import json,sys; json.load(open(sys.argv[1]))" "$WORK/sv-400" 2>/dev/null \
       && [ ! -f "$WORK/stub-env" ]; then
        pass "spec_version=$bad is rejected pre-stream (400 JSON)"
    else
        fail "spec_version=$bad returned $code (expected 400 JSON, no scan)"
    fi
done

echo "== lang: the request's language decides REPORT_LANG, not this server's own locale =="
rm -f "$WORK/stub-env"
sse_events "project=lang1&version=1.0&source=current-dir&lang=ko" >/dev/null
if [ "$(sed -n 's/^REPORT_LANG=//p' "$WORK/stub-env")" = "ko" ]; then
    pass "lang=ko -> REPORT_LANG=ko in the run-scan env"
else
    fail "lang=ko did not reach the scan env as REPORT_LANG" "$(cat "$WORK/stub-env")"
fi
rm -f "$WORK/stub-env"
sse_events "project=lang2&version=1.0&source=current-dir&lang=en" >/dev/null
if [ "$(sed -n 's/^REPORT_LANG=//p' "$WORK/stub-env")" = "en" ]; then
    pass "lang=en -> REPORT_LANG=en in the run-scan env"
else
    fail "lang=en did not reach the scan env as REPORT_LANG" "$(cat "$WORK/stub-env")"
fi
# Omitted and out-of-allowlist both fall back to en -- a typo in the query
# param is not a reason to fail a scan, same rule as conformance_profile.
rm -f "$WORK/stub-env"
sse_events "project=lang3&version=1.0&source=current-dir" >/dev/null
if [ "$(sed -n 's/^REPORT_LANG=//p' "$WORK/stub-env")" = "en" ]; then
    pass "no lang param -> REPORT_LANG defaults to en"
else
    fail "REPORT_LANG did not default to en with no lang param" "$(cat "$WORK/stub-env")"
fi
rm -f "$WORK/stub-env"
sse_events "project=lang4&version=1.0&source=current-dir&lang=fr" >/dev/null
if [ "$(sed -n 's/^REPORT_LANG=//p' "$WORK/stub-env")" = "en" ]; then
    pass "lang=fr (not en/ko) falls back to REPORT_LANG=en"
else
    fail "an out-of-allowlist lang value did not fall back to en" "$(cat "$WORK/stub-env")"
fi

echo "== _env_flag_value: sanitizer for the sibling docker-run -e argument =="
if python3 - "$ROOT_DIR" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

# A legal entity name keeps the punctuation it actually needs -- this is the
# same sanitizer PROJECT_NAME goes through, so widening it here also fixes a
# name like "SK Telecom Co., Ltd." losing its comma there.
assert server._env_flag_value("SK Telecom Co., Ltd.") == "SK Telecom Co., Ltd.", server._env_flag_value("SK Telecom Co., Ltd.")
assert server._env_flag_value("(주)에스케이 & 파트너스") == "(주)에스케이 & 파트너스", server._env_flag_value("(주)에스케이 & 파트너스")
assert server._env_flag_value("O'Reilly Media") == "O'Reilly Media", server._env_flag_value("O'Reilly Media")

# $ and backticks are still stripped -- the two bytes that actually start a
# command substitution -- even though the now-wider charset keeps the
# parentheses around them (a legal entity name may need those too, e.g. a
# "(주)" prefix); the result is inert literal text, not two bytes short of a
# shell command. This value is not a shell string anywhere it goes (see the
# SBOM_AUTHOR forwarding tests above and bomlens.sh's own printf %q path),
# but the sanitizer keeps stripping $ and ` anyway as its own docstring's
# defense-in-depth describes.
mangled = server._env_flag_value("Evil $(touch /tmp/PWNED) `touch /tmp/PWNED2`")
assert "$" not in mangled and "`" not in mangled, mangled
assert mangled == "Evil (touch /tmp/PWNED) touch /tmp/PWNED2", mangled

# Still bounded.
assert len(server._env_flag_value("x" * 300)) == 256

# The SBOM author and product supplier keep the angle brackets that mark their
# URL or email ("Name <https://...>", "Name <address@host>") on the sibling
# docker-run path, and lose the same shell bytes as every other value.
for v in ("SK Telecom Co., Ltd. <https://www.sktelecom.com>", "ACME <sbom@acme.example>"):
    assert server._env_contact_value(v) == v, server._env_contact_value(v)
assert server._env_contact_value("A <b> $(x) `y`;|") == "A <b> (x) y", server._env_contact_value("A <b> $(x) `y`;|")
assert len(server._env_contact_value("x" * 300)) == 256
assert server._one_line_field(" a\nb\x7f ", 10) == "a b", repr(server._one_line_field(" a\nb\x7f ", 10))
PY
then
    pass "_env_flag_value and _env_contact_value keep legal-entity punctuation (and <> for contacts) and still strip shell metacharacters"
else
    fail "_env_flag_value sanitizer check failed (see assertion above)"
fi

echo "== upload: web upload params map to the run-scan env (token via single-use cred) =="
echo ok > "$STUB_MODE_FILE"
# No upload params -> the scan stays generate-only (UPLOAD_ENABLED not "true").
rm -f "$WORK/stub-env"
sse_events "project=noup&version=1.0&source=current-dir" >/dev/null
if [ "$(sed -n 's/^UPLOAD_ENABLED=//p' "$WORK/stub-env")" != "true" ]; then
    pass "no upload params -> scan stays generate-only"
else
    fail "scan enabled upload without any upload params" "$(cat "$WORK/stub-env")"
fi
# Stash the upload token the same single-use way the frontend does, then scan
# with TRUSCA upload params and assert the server mapped them into run-scan's env.
UPCID=$(curl -sS -X POST "$BASE2/git-cred" -H 'Content-Type: application/json' \
    -d '{"token":"secret-upload-tok"}' \
    | python3 -c 'import sys,json;print(json.load(sys.stdin)["credId"])')
rm -f "$WORK/stub-env"
sse_events "project=up&version=1.0&source=current-dir&upload_target=trusca&upload_url=https://trusca.example&trusca_project_id=proj-123&upload_cred=$UPCID" >/dev/null
if python3 - "$WORK/stub-env" <<'PY'
import sys
env = dict(l.rstrip("\n").split("=", 1) for l in open(sys.argv[1]) if "=" in l)
assert env.get("UPLOAD_ENABLED") == "true", env
assert env.get("UPLOAD_TARGET") == "trusca", env
assert env.get("API_URL") == "https://trusca.example", env
assert env.get("API_KEY") == "secret-upload-tok", env
assert env.get("TRUSCA_PROJECT_ID") == "proj-123", env
PY
then
    pass "TRUSCA upload params -> UPLOAD_ENABLED/UPLOAD_TARGET/API_URL/TRUSCA_PROJECT_ID + API_KEY from the single-use cred"
else
    fail "upload env mapping is wrong" "$(cat "$WORK/stub-env")"
fi
# The credId is single-use: a second scan reusing it must not carry the token.
rm -f "$WORK/stub-env"
sse_events "project=up2&version=1.0&source=current-dir&upload_target=trusca&upload_url=https://trusca.example&trusca_project_id=proj-123&upload_cred=$UPCID" >/dev/null
if [ -z "$(sed -n 's/^API_KEY=//p' "$WORK/stub-env")" ] \
   && [ "$(sed -n 's/^UPLOAD_ENABLED=//p' "$WORK/stub-env")" != "true" ]; then
    pass "upload credId is single-use (reuse carries no token, upload stays off)"
else
    fail "upload credId was reusable (token leaked to a second scan)" "$(cat "$WORK/stub-env")"
fi

echo "== a HuggingFace dataset in the AI-model field runs as DATASET here =="
# A dataset id has the model id's owner/name form, so the address or the
# "datasets/" prefix tells them apart, as in bomlens.sh. It needs neither
# Docker nor the AI image: this server has neither and the scan still starts.
echo ok > "$STUB_MODE_FILE"
for pair in "datasets%2Fallenai%2Ftulu-3-sft-mixture|hf:allenai/tulu-3-sft-mixture" \
            "https%3A%2F%2Fhuggingface.co%2Fdatasets%2Forg%2Fds%2Ftree%2Fmain|hf:org/ds" \
            "huggingface.co%2Fdatasets%2Forg%2Fds|hf:org/ds" \
            "hf%3Aorg%2Fds|hf:org/ds" \
            "datasets%2Fsquad|hf:squad"; do
    q="${pair%%|*}"; want="${pair##*|}"
    rm -f "$WORK/stub-env"
    sse_events "project=hfds&version=1.0&source=ai-model&target=$q" >/dev/null
    if [ "$(sed -n 's/^MODE=//p' "$WORK/stub-env")" = "DATASET" ] \
       && [ "$(sed -n 's/^DATASET_REF=//p' "$WORK/stub-env")" = "$want" ]; then
        pass "source=ai-model with $want runs as DATASET (no Docker needed)"
    else
        fail "dataset reference not routed: $q" "$(cat "$WORK/stub-env" 2>/dev/null)"
    fi
done
rm -f "$WORK/stub-env"
events=$(sse_events "project=hfds&version=1.0&source=ai-model&target=datasets%2F..%2Fetc")
if echo "$events" | grep -q "Unsupported HuggingFace dataset reference" && [ ! -f "$WORK/stub-env" ]; then
    pass "a malformed dataset reference is refused before any scan"
else
    fail "malformed dataset reference was not refused" "$events"
fi

echo "== AI usage scenario param (usage= -> AI_USAGE_CONTEXT) =="
echo ok > "$STUB_MODE_FILE"
# An out-of-allowlist value is refused before the stream starts (HTTP 400 JSON),
# so a crafted scenario can never reach the scan environment.
code=$(curl -s -o "$WORK/usage-400" -w '%{http_code}' \
    "$BASE2/scan-stream?project=use&version=1.0&source=current-dir&usage=commercial")
if [ "$code" = "400" ] && python3 -c "import json,sys; json.load(open(sys.argv[1]))" "$WORK/usage-400" 2>/dev/null; then
    pass "invalid usage value is rejected pre-stream (400 JSON)"
else
    fail "invalid usage returned $code (expected 400 JSON)"
fi
# A valid scenario is accepted (normal SSE run) and reaches run-scan as
# AI_USAGE_CONTEXT with the exact allowlist literal.
rm -f "$WORK/stub-env"
events=$(sse_events "project=use&version=1.0&source=current-dir&usage=redistribute")
if echo "$events" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
assert [e for e in evs if e['event'] == 'done'][0]['data']['ok'] is True, evs
" && [ "$(sed -n 's/^AI_USAGE_CONTEXT=//p' "$WORK/stub-env")" = "redistribute" ]; then
    pass "valid usage accepted; AI_USAGE_CONTEXT reaches the run-scan env"
else
    fail "valid usage did not reach the run-scan env" "$(cat "$WORK/stub-env" 2>/dev/null)"
fi
# No usage param -> the var stays unset (assessment runs without a scenario).
rm -f "$WORK/stub-env"
sse_events "project=use2&version=1.0&source=current-dir" >/dev/null
if [ -z "$(sed -n 's/^AI_USAGE_CONTEXT=//p' "$WORK/stub-env")" ]; then
    pass "no usage param -> AI_USAGE_CONTEXT not set"
else
    fail "AI_USAGE_CONTEXT leaked without a usage param" "$(cat "$WORK/stub-env")"
fi

echo "== resolve_models option (MODEL_RESOLVE, recorded as resolveModels) =="
resolve_check() {  # $1 query, $2 expected MODEL_RESOLVE ("true" or ""), $3 expected resolveModels
    rm -f "$WORK/stub-env"
    events=$(sse_events "$1")
    echo "$events" | RM_WANT="$3" python3 -c "
import sys, json, os
evs = json.load(sys.stdin)
d = [e for e in evs if e['event'] == 'done'][0]['data']
assert d['ok'] is True, d
assert d['scanConfig']['resolveModels'] is (os.environ['RM_WANT'] == 'true'), d['scanConfig']
" && [ "$(sed -n 's/^MODEL_RESOLVE=//p' "$WORK/stub-env")" = "$2" ]
}
if resolve_check "project=rm1&version=1.0&source=current-dir&resolve_models=true" true true; then
    pass "resolve_models=true on a source scan -> MODEL_RESOLVE=true, resolveModels recorded true"
else
    fail "resolve_models=true was not applied to a source scan" "$(cat "$WORK/stub-env" 2>/dev/null)"
fi
if resolve_check "project=rm2&version=1.0&source=current-dir&resolve_models=false" false false \
   && resolve_check "project=rm3&version=1.0&source=current-dir" false false; then
    pass "resolve_models false/absent -> MODEL_RESOLVE=false, resolveModels recorded false"
else
    fail "resolve_models default is not off" "$(cat "$WORK/stub-env" 2>/dev/null)"
fi
if resolve_check "project=rm4&version=1.0&source=ai-model&target=hf%3Aorg%2Fds&resolve_models=true" false false; then
    pass "resolve_models is never passed to a non-source mode"
else
    fail "resolve_models reached a non-source mode" "$(cat "$WORK/stub-env" 2>/dev/null)"
fi

# Conversion needs the pipeline helper + syft in this image, or a sibling scanner
# container. This second server has neither: no docker socket, and SBOM_LIB_DIR
# points at nothing so the helper is missing however the developer's machine is
# equipped (a host syft would otherwise make the first server capable). The export
# must then say so plainly instead of failing opaquely.
echo "== Yocto build directory routes to ANALYZE through the scan stream =="
echo ok > "$STUB_MODE_FILE"
yev=$(sse_events "project=yocto&version=1.0&source=rootfs-dir&target=$YOCTOROOT")
if echo "$yev" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
logs = [e['data'] for e in evs if e['event'] == 'log']
done = [e['data'] for e in evs if e['event'] == 'done']
assert len(done) == 1, evs
d = done[0]
assert d['ok'] is True, d
# The run is an SBOM analysis, not a directory scan of the build tree.
assert d['mode'] == 'ANALYZE', d['mode']
# The result page must say what this turned out to be, and name the folder.
assert d['scanConfig']['source'] == 'yocto-build-dir', d['scanConfig']
assert d['scanConfig']['sourceLabel'] == '/host/poky-build', d['scanConfig']
# The folder the user picked is kept, so a re-scan replays the same detection.
assert d['scanConfig']['target'].endswith('poky-build'), d['scanConfig']
assert any('Yocto build directory' in ln for ln in logs), logs
assert any('Image SBOM' in ln for ln in logs), logs
"; then
    pass "a picked Yocto build directory is analyzed as its image SBOM"
else
    fail "Yocto build directory routing failed" "$yev"
fi

# The scanner has to receive the document, not the folder: ANALYZE_SBOM points at
# the file the build published, and no directory target is set.
if grep -q '^MODE=ANALYZE$' "$WORK/stub-env" \
   && grep -q '^ANALYZE_SBOM=.*/tmp/deploy/images/qemux86-64/core-image-minimal.rootfs.spdx.json$' "$WORK/stub-env" \
   && grep -q '^YOCTO_FROM_BUILD=true$' "$WORK/stub-env" \
   && grep -q '^TARGET_DIR=$' "$WORK/stub-env"; then
    pass "the scanner is handed the image SBOM (ANALYZE_SBOM), not the build tree, marked as found in a build"
else
    fail "wrong scan environment for a Yocto build directory" "$(cat "$WORK/stub-env")"
fi
# ANALYZE with no explicit conformance_profile defaults to skt-submission (a
# document under submission review), not the "default" a generated SBOM gets.
if grep -q '^CONFORMANCE_PROFILE=skt-submission$' "$WORK/stub-env"; then
    pass "ANALYZE defaults the conformance profile to skt-submission"
else
    fail "ANALYZE conformance profile default" "$(cat "$WORK/stub-env")"
fi

echo "== conformance_profile param (-> CONFORMANCE_PROFILE) =="
echo ok > "$STUB_MODE_FILE"
# No param, not ANALYZE -> the "default" profile (matches the CLI's default).
rm -f "$WORK/stub-env"
sse_events "project=cp1&version=1.0&source=current-dir" >/dev/null
if grep -q '^CONFORMANCE_PROFILE=default$' "$WORK/stub-env"; then
    pass "no conformance_profile param -> default profile for a generated SBOM"
else
    fail "conformance profile default for a generated SBOM" "$(cat "$WORK/stub-env")"
fi
# An explicit choice is honored regardless of mode.
rm -f "$WORK/stub-env"
sse_events "project=cp2&version=1.0&source=current-dir&conformance_profile=skt-submission" >/dev/null
if grep -q '^CONFORMANCE_PROFILE=skt-submission$' "$WORK/stub-env"; then
    pass "an explicit conformance_profile is honored"
else
    fail "explicit conformance_profile" "$(cat "$WORK/stub-env")"
fi
rm -f "$WORK/stub-env"
sse_events "project=cp4&version=1.0&source=current-dir&conformance_profile=bsi-tr-03183-2" >/dev/null
if grep -q '^CONFORMANCE_PROFILE=bsi-tr-03183-2$' "$WORK/stub-env"; then
    pass "the bsi-tr-03183-2 conformance_profile is passed through"
else
    fail "bsi-tr-03183-2 conformance_profile" "$(cat "$WORK/stub-env")"
fi
# An unrecognized value is not a client error (unlike usage=): it warns and
# falls back to the per-mode default, same rule bomlens.sh applies to an
# unknown --conformance-profile.
rm -f "$WORK/stub-env"
events=$(sse_events "project=cp3&version=1.0&source=current-dir&conformance_profile=bogus")
if echo "$events" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
assert [e for e in evs if e['event'] == 'done'][0]['data']['ok'] is True, evs
" && grep -q '^CONFORMANCE_PROFILE=default$' "$WORK/stub-env"; then
    pass "an unrecognized conformance_profile falls back to default, scan still runs"
else
    fail "unrecognized conformance_profile handling" "$events / $(cat "$WORK/stub-env" 2>/dev/null)"
fi

# A picked folder that is not a Yocto build must still be a directory scan —
# the detection may not take over an ordinary rootfs target.
pev=$(sse_events "project=plain&version=1.0&source=rootfs-dir&target=$PLAINROOT")
if echo "$pev" | python3 -c "
import sys, json
done = [e['data'] for e in json.load(sys.stdin) if e['event'] == 'done']
assert len(done) == 1, done
assert done[0]['mode'] == 'ROOTFS', done[0]['mode']
assert done[0]['scanConfig']['source'] == 'rootfs-dir', done[0]['scanConfig']
"; then
    pass "an ordinary picked folder still runs as a directory scan"
else
    fail "plain directory scan regressed" "$pev"
fi

# A Yocto build directory with no SPDX document stops the run and says which
# setting produces one, instead of falling back to scanning the build tree.
NOSBOMROOT="$YOCTOROOT/tmp/deploy/images/empty-machine"
mkdir -p "$NOSBOMROOT/conf"
echo 'BBLAYERS = "x"' > "$NOSBOMROOT/conf/bblayers.conf"
nev=$(sse_events "project=nosbom&version=1.0&source=rootfs-dir&target=$NOSBOMROOT")
if echo "$nev" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
errs = [e['data']['detail'] for e in evs if e['event'] == 'error']
done = [e['data'] for e in evs if e['event'] == 'done']
assert errs and 'neither an SPDX SBOM' in errs[0], evs
assert 'create-spdx-3.0' in errs[0], errs
assert len(done) == 1 and done[0]['ok'] is False, done
"; then
    pass "a build directory with no SBOM fails with the setting to add"
else
    fail "no-SBOM build directory handling wrong" "$nev"
fi

# A real SPDX 2.x deploy directory holds the archive and nothing else, so the
# browser has to find and analyze the archive itself.
AROOT="$YOCTOROOT/tmp/deploy/images/archive-only"
mkdir -p "$AROOT/conf" "$AROOT/tmp/deploy/images/m1"
echo 'BBLAYERS = "x"' > "$AROOT/conf/bblayers.conf"
: > "$AROOT/tmp/deploy/images/m1/img.rootfs.spdx.tar.zst"
aev=$(sse_events "project=arch&version=1.0&source=rootfs-dir&target=$AROOT")
if echo "$aev" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
logs = [e['data'] for e in evs if e['event'] == 'log']
done = [e['data'] for e in evs if e['event'] == 'done']
assert len(done) == 1 and done[0]['mode'] == 'ANALYZE', evs
assert done[0]['scanConfig']['source'] == 'yocto-build-dir', done[0]['scanConfig']
assert any('inside this archive' in ln for ln in logs), logs
"; then
    pass "an archive-only build directory is analyzed as the archive"
else
    fail "archive-only routing wrong" "$aev"
fi
if grep -q '^ANALYZE_SBOM=.*\.spdx\.tar\.zst$' "$WORK/stub-env"; then
    pass "the scanner is handed the archive"
else
    fail "the archive did not reach the scanner" "$(cat "$WORK/stub-env")"
fi

# A build that produced no SPDX still recorded what it shipped. Reading those
# records beats refusing: the image package manifest is the installed set, the
# license manifest carries the licenses, and cve-check the verdicts.
MFROOT="$YOCTOROOT/tmp/deploy/images/manifest-only"
mkdir -p "$MFROOT/conf" "$MFROOT/tmp/deploy/images/qemuarm" "$MFROOT/tmp/deploy/licenses/img-20260101" "$MFROOT/tmp/log/cve"
echo 'BBLAYERS = "x"' > "$MFROOT/conf/bblayers.conf"
printf 'busybox core2-64 1.36.1\nlibz1 core2-64 1.3\n' \
    > "$MFROOT/tmp/deploy/images/qemuarm/img-qemuarm.rootfs.manifest"
printf 'PACKAGE NAME: busybox\nPACKAGE VERSION: 1.36.1\nRECIPE NAME: busybox\nLICENSE: GPL-2.0-only\n\n' \
    > "$MFROOT/tmp/deploy/licenses/img-20260101/license.manifest"
printf '{"version":"1","package":[{"name":"busybox","version":"1.36.1","issue":[{"id":"CVE-2022-28391","status":"Unpatched","scorev3":"9.8","summary":"x","link":"y"}]}]}\n' \
    > "$MFROOT/tmp/log/cve/cve-summary.json"
mev=$(sse_events "project=mfonly&version=1.0&source=rootfs-dir&target=$MFROOT")
if echo "$mev" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
logs = [e['data'] for e in evs if e['event'] == 'log']
done = [e['data'] for e in evs if e['event'] == 'done']
assert len(done) == 1 and done[0]['ok'] is True, evs
assert done[0]['mode'] == 'ANALYZE', done[0]['mode']
assert done[0]['scanConfig']['source'] == 'yocto-build-dir', done[0]['scanConfig']
assert any('reading the manifests' in ln for ln in logs), logs
"; then
    pass "a build with no SPDX is read from the manifests it did write"
else
    fail "manifest fallback failed" "$mev"
fi

# The scanner is pointed at the build directory itself, since the records it
# needs are spread across it — and no document is claimed to exist.
if grep -q '^MODE=ANALYZE$' "$WORK/stub-env" \
   && grep -q '^ANALYZE_SBOM=$' "$WORK/stub-env"; then
    pass "the manifest path hands over the build directory, not a document"
else
    fail "wrong scan environment for the manifest fallback" "$(cat "$WORK/stub-env")"
fi

# The recorded source is not an input the form offers, so re-scanning one comes
# back as the directory input it was picked with — and detection runs again.
rev=$(sse_events "project=yocto&version=1.0&source=yocto-build-dir&target=$YOCTOROOT")
if echo "$rev" | python3 -c "
import sys, json
done = [e['data'] for e in json.load(sys.stdin) if e['event'] == 'done']
assert len(done) == 1, done
assert done[0]['ok'] is True, done[0]
assert done[0]['mode'] == 'ANALYZE', done[0]['mode']
assert done[0]['scanConfig']['source'] == 'yocto-build-dir', done[0]['scanConfig']
"; then
    pass "re-scanning a Yocto scan replays the folder and detects it again"
else
    fail "re-scan of a Yocto build directory failed" "$rev"
fi

echo "== SPDX export without a converter =="
caps2=$(curl -fsS "$BASE2/capabilities" 2>/dev/null)
if echo "$caps2" | python3 -c "
import sys, json
c = json.load(sys.stdin)
assert c.get('spdxExport') is False, c
assert c.get('spdxSibling') is False, c
" 2>/dev/null; then
    pass "/capabilities reports spdxExport false with no syft and no docker"
else
    fail "/capabilities spdxExport wrong" "$caps2"
fi
mkdir -p "$OUT2/spdxnone_1.0"
echo '{"bomFormat":"CycloneDX"}' > "$OUT2/spdxnone_1.0/spdxnone_1.0_bom.json"
code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE2/spdx-export?id=spdxnone_1.0")
[ "$code" = "503" ] && pass "/spdx-export reports 503 when no converter is available" || fail "/spdx-export unavailable returned $code (expected 503)"

echo "== concurrent scans of the same project do not share a run folder =="
# Two scans of the same project+version resolved to the same run folder, and the
# artifacts inside are named from project/version rather than from the folder,
# so both containers wrote the same filenames in the same place. Post-processing
# rewrites each artifact in place, so the moves interleaved and the surviving
# file mixed both runs. Measured: log4j-core 2.14.1 reports 14 vulnerabilities
# alone and 0 in both tabs when scanned twice at once.
if python3 - "$SERVER" <<'CLAIMPY'
import importlib.util, sys
from datetime import datetime
spec = importlib.util.spec_from_file_location("server", sys.argv[1])
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)

claim = server.claim_run_id
FIXED = datetime(2026, 9, 3, 14, 0, 0)

# Nothing in flight: the plain prefix, exactly as before.
assert claim("app_1.0", set()) == "app_1.0"

# One in flight: the second scan is pushed onto its own folder.
active = {"app_1.0"}
second = claim("app_1.0", active, now=FIXED)
assert second != "app_1.0", second
assert second.startswith("app_1.0_"), second

# Three tabs at once. The timestamp is second-resolution, so the second and
# third would collide on it alone — which is the case this exists for, and the
# one a two-tab test would pass straight through.
active = set()
ids = []
for _ in range(3):
    got = claim("race_1", active, now=FIXED)
    active.add(got)          # the caller registers under the same lock
    ids.append(got)
assert len(set(ids)) == 3, ids

# A finished scan of another project is irrelevant.
assert claim("other_2.0", {"app_1.0"}) == "other_2.0"

# ?timestamp=true still opts in explicitly, with nothing in flight.
forced = claim("app_1.0", set(), now=FIXED, force_suffix=True)
assert forced.startswith("app_1.0_"), forced
assert forced != "app_1.0"

# Every id has to survive the path barrier the write side applies.
for rid in ids + [second, forced]:
    assert server.scan_id_ok(rid), rid
print("ok")
CLAIMPY
then
    pass "a run folder is claimed per concurrent scan, three-way collision included"
else
    fail "concurrent scans still resolve to the same run folder"
fi

# "Keep both" names the folder by the user's clock, not the container's UTC.
# The browser sends Date.getTimezoneOffset() as tz_offset; anything that is not
# a plain integer in the real range is ignored.
if python3 - "$SERVER" <<'TZPY'
import importlib.util, sys
from datetime import datetime, timezone
spec = importlib.util.spec_from_file_location("server", sys.argv[1])
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)
utc = datetime(2026, 11, 21, 2, 59, 12, tzinfo=timezone.utc)
local = server.client_local_now
# Seoul is UTC+9, which JavaScript reports as -540.
assert local("-540", utc) == datetime(2026, 11, 21, 11, 59, 12), local("-540", utc)
assert local("300", utc) == datetime(2026, 11, 20, 21, 59, 12)
assert local("0", utc) == datetime(2026, 11, 21, 2, 59, 12)
for bad in ("", None, "abc", "1e3", "-541.5", "9999", "-841", "721", " 60;rm", "0x10", "+60"):
    assert local(bad, utc) is None, bad
rid = server.claim_run_id("mvn_1", set(), now=local("-540", utc), force_suffix=True)
assert rid == "mvn_1_20261121-115912", rid
print("ok")
TZPY
then
    pass "a kept folder is named by the browser's local time, and a bad offset is ignored"
else
    fail "a kept folder is not named by the browser's local time"
fi
if grep -q 'now=client_local_now(g("tz_offset"))' "$SERVER"; then
    pass "the scan launch passes the browser's offset to claim_run_id"
else
    fail "the scan launch does not use tz_offset for the run folder suffix"
fi

# The claim is released on every exit, including a client that closed the stream
# mid-scan. A name left behind would push every later scan of that project onto
# a suffixed folder for the life of the process.
n_add=$(grep -c "_scan_active.add(" "$SERVER")
n_del=$(grep -c "_scan_active.discard(" "$SERVER")
if [ "$n_add" = "1" ] && [ "$n_del" -ge "2" ]; then
    pass "the claim is released on the early-return path and in the finally"
else
    fail "claim/release are unbalanced (add=$n_add, discard=$n_del)"
fi

echo "== the writable source copy is not dot-named =="
# Gradle names a root project after its folder and refuses a name that starts
# with a dot, so the copy sits in OUTPUT_DIR/.srccopy/srccopy-<hex>: a plain
# name for the copy, a dot-named parent that keeps it out of the scan list.
SC_OUT="$WORK/srccopy-out"; mkdir -p "$SC_OUT/.srccopy-0123456789abcdef" "$WORK/srccopy-src/app"
echo '{}' > "$WORK/srccopy-src/app/package.json"
if SBOM_OUTPUT_DIR="$SC_OUT" python3 -I - "$ROOT_DIR" "$SC_OUT" "$WORK/srccopy-src" <<'SCPY'
import os, re, shutil, sys
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
out, src = sys.argv[2], sys.argv[3]
d = server.new_source_copy_dir()
assert os.path.dirname(d) == os.path.join(out, ".srccopy"), d
assert re.fullmatch(r"srccopy-[0-9a-f]{16}", os.path.basename(d)), d
assert server.new_source_copy_dir() != d
server.copy_tree_without(src, d, [])
assert os.path.isfile(os.path.join(d, "app", "package.json"))
# Neither the new copy nor a leftover of the old layout is listed as a scan.
assert server.list_scans() == [], server.list_scans()
shutil.rmtree(d)
assert not os.path.exists(d)
text = open(server.__file__).read()
assert '".srccopy-" + secrets' not in text
assert text.count("cleanup_dir = new_source_copy_dir()") == 2
print("ok")
SCPY
then
    pass "the source copy has a plain folder name under a hidden parent and stays out of the scan list"
else
    fail "the source copy is still dot-named or shows up as a scan"
fi

echo "== sibling image refresh: an already-present image is re-pulled quietly =="
# _sibling_image_present only means the tag was pulled at SOME point; the sibling
# firmware/aibom/deep-cve image (and the base scanner image, for on-demand SPDX)
# can otherwise sit on a stale `:latest` layer forever. run_sibling_scan /
# convert_bom_to_spdx now call refresh_sibling_image_quietly(image, on_log) in
# that case, real `docker pull`, bounded by a STALL timeout (not elapsed time) so
# it never meaningfully delays a scan. A fake `docker` on PATH stands in for the
# daemon; _SIBLING_REFRESH_STALL_SECS shortens the stall bound so a simulated
# stalled pull gives up in ~1s instead of the real-world 12s default.
FAKEDOCKER="$WORK/fakedockerbin"; mkdir -p "$FAKEDOCKER"
FAKE_DOCKER_LOG="$WORK/fakedocker.log"
cat > "$FAKEDOCKER/docker" <<'STUB'
#!/usr/bin/env bash
echo "docker $*" >> "${FAKE_DOCKER_LOG:-/dev/null}"
case "${1:-}" in
  pull)
    case "${FAKE_DOCKER_PULL_MODE:-uptodate}" in
      uptodate)
        echo "Status: Image is up to date for ${2:-image}"
        exit 0 ;;
      fail)
        echo "Error response from daemon: pull access denied" >&2
        exit 1 ;;
      stall)
        sleep 30
        exit 0 ;;
      partial)
        # One real layer-status line (matches server.PullProgress's format), then
        # nothing — a download that started but stopped making progress.
        echo "17a39c0ba978: Downloading"
        sleep 30
        exit 0 ;;
    esac
    ;;
  run) exit 0 ;;
  *) exit 0 ;;
esac
STUB
chmod +x "$FAKEDOCKER/docker"

# Case 1: the fake pull reports up to date immediately -> refresh finishes in a
# fraction of a second, and the scan proceeds all the way to the sibling `docker
# run`. _sibling_image_present is stubbed (this is not a test of the presence
# check itself), but refresh_sibling_image_quietly runs FOR REAL against the
# fake docker on PATH.
if SBOM_OUTPUT_DIR="$OUT" PATH="$FAKEDOCKER:$PATH" FAKE_DOCKER_LOG="$FAKE_DOCKER_LOG" \
   FAKE_DOCKER_PULL_MODE=uptodate python3 - "$ROOT_DIR" <<'PY'
import os, sys, time
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

server._self_container_id = lambda: "selfcid000000"
server._sibling_scan_mounts = lambda cid, wanted, why=None, **kw: []
server._sibling_image_present = lambda image: True

run_out = server.OUTPUT_DIR + "/run_1"
logs = []
started = time.monotonic()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-aibom:1.5.0", "AIBOM", run_out,
    logs.append, model_id="openai/clip",
)
elapsed = time.monotonic() - started
assert rc == 0, (rc, logs)
assert elapsed < 5, "an up-to-date refresh must not meaningfully delay the scan (%.1fs)" % elapsed
assert any("launching" in ln for ln in logs), logs
STUB_LOG = os.environ["FAKE_DOCKER_LOG"]
with open(STUB_LOG) as fh:
    calls = fh.read()
assert "docker pull ghcr.io/sktelecom/bomlens-aibom:1.5.0" in calls, calls
assert "docker run" in calls, "the scan must still reach the sibling docker run"
PY
then
    pass "an up-to-date fake pull finishes fast and the scan reaches the sibling docker run"
else
    fail "up-to-date refresh case failed (see assertion above)"
fi

# Case 2: the fake pull hangs with NO output at all (offline / blocked network).
# With the stall bound shortened to ~1s, refresh_sibling_image_quietly must give
# up quickly and the scan must still proceed — the refresh is best-effort and
# must never be the thing that fails a scan.
: > "$FAKE_DOCKER_LOG"
if SBOM_OUTPUT_DIR="$OUT" PATH="$FAKEDOCKER:$PATH" FAKE_DOCKER_LOG="$FAKE_DOCKER_LOG" \
   FAKE_DOCKER_PULL_MODE=stall _SIBLING_REFRESH_STALL_SECS=1 python3 - "$ROOT_DIR" <<'PY'
import os, sys, time
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
assert server._SIBLING_REFRESH_STALL_SECS == 1.0, server._SIBLING_REFRESH_STALL_SECS

server._self_container_id = lambda: "selfcid000000"
server._sibling_scan_mounts = lambda cid, wanted, why=None, **kw: []
server._sibling_image_present = lambda image: True

run_out = server.OUTPUT_DIR + "/run_1"
logs = []
started = time.monotonic()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-aibom:1.5.0", "AIBOM", run_out,
    logs.append, model_id="openai/clip",
)
elapsed = time.monotonic() - started
assert rc == 0, (rc, logs)
assert elapsed < 10, "a fully stalled refresh must give up quickly, not hang (%.1fs)" % elapsed
assert any("skipped" in ln for ln in logs), logs
assert any("launching" in ln for ln in logs), logs
PY
then
    pass "a fully stalled fake pull is given up on quickly and the scan still proceeds"
else
    fail "stalled refresh case failed (see assertion above)"
fi

# Case 3: the fake pull prints one real layer line (a download actually started)
# and then stalls — same outcome as case 2 (the scan must proceed), and this
# also exercises the PullProgress reader path inside the refresh.
: > "$FAKE_DOCKER_LOG"
if SBOM_OUTPUT_DIR="$OUT" PATH="$FAKEDOCKER:$PATH" FAKE_DOCKER_LOG="$FAKE_DOCKER_LOG" \
   FAKE_DOCKER_PULL_MODE=partial _SIBLING_REFRESH_STALL_SECS=1 python3 - "$ROOT_DIR" <<'PY'
import os, sys, time
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

server._self_container_id = lambda: "selfcid000000"
server._sibling_scan_mounts = lambda cid, wanted, why=None, **kw: []
server._sibling_image_present = lambda image: True

run_out = server.OUTPUT_DIR + "/run_1"
logs = []
started = time.monotonic()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-deep-cve:1.5.0", "IMAGE", run_out,
    logs.append, target_image="ghcr.io/library/nginx:1.25",
)
elapsed = time.monotonic() - started
assert rc == 0, (rc, logs)
assert elapsed < 10, "a stalled-after-progress refresh must give up quickly too (%.1fs)" % elapsed
assert any("launching" in ln for ln in logs), logs
PY
then
    pass "a fake pull that starts and then stalls still lets the scan proceed"
else
    fail "partial-progress refresh case failed (see assertion above)"
fi

# Case 4: the fake pull exits immediately with a non-zero code (a rejected pull,
# not a stall) — also best-effort, also must not block the scan.
: > "$FAKE_DOCKER_LOG"
if SBOM_OUTPUT_DIR="$OUT" PATH="$FAKEDOCKER:$PATH" FAKE_DOCKER_LOG="$FAKE_DOCKER_LOG" \
   FAKE_DOCKER_PULL_MODE=fail python3 - "$ROOT_DIR" <<'PY'
import os, sys, time
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

server._self_container_id = lambda: "selfcid000000"
server._sibling_scan_mounts = lambda cid, wanted, why=None, **kw: []
server._sibling_image_present = lambda image: True

run_out = server.OUTPUT_DIR + "/run_1"
logs = []
started = time.monotonic()
rc = server.run_sibling_scan(
    "ghcr.io/sktelecom/bomlens-firmware:1.5.0", "FIRMWARE", run_out,
    logs.append, upload_file=server.UPLOAD_DIR + "/tok/fw.bin",
)
elapsed = time.monotonic() - started
assert rc == 0, (rc, logs)
assert elapsed < 5, "an immediately-failing pull must not delay the scan (%.1fs)" % elapsed
assert any("skipped" in ln for ln in logs), logs
PY
then
    pass "a fake pull that exits with an error is skipped without blocking the scan"
else
    fail "failing-pull refresh case failed (see assertion above)"
fi

# convert_bom_to_spdx's sibling scanner-image path takes the same refresh branch;
# confirm it also runs to completion with a real (fake) docker pull on PATH.
: > "$FAKE_DOCKER_LOG"
if SBOM_OUTPUT_DIR="$OUT" PATH="$FAKEDOCKER:$PATH" FAKE_DOCKER_LOG="$FAKE_DOCKER_LOG" \
   FAKE_DOCKER_PULL_MODE=uptodate python3 - "$ROOT_DIR" <<'PY'
import os, sys, time
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

captured = {}
def fake_stream(args, on_log, **kw):
    captured["args"] = args
    return 0
server._stream_cmd = fake_stream
server._sibling_image_present = lambda image: True
server._self_container_id = lambda: "selfcid000000"
server.docker_cli_present = lambda: True
server.docker_capable = lambda: True
server.spdx_convert_capable = lambda: False
server._sibling_scan_mounts = lambda cid, wanted, why=None, **kw: []

bom = server.OUTPUT_DIR + "/run_1/run_1_bom.json"
spdx = server.OUTPUT_DIR + "/run_1/run_1_bom.spdx.json"
started = time.monotonic()
rc = server.convert_bom_to_spdx(bom, spdx, False, lambda ln: None)
elapsed = time.monotonic() - started
assert rc == 0, rc
assert elapsed < 5, "an up-to-date refresh must not meaningfully delay SPDX export (%.1fs)" % elapsed
assert "--entrypoint" in captured["args"], captured["args"]
PY
then
    pass "the on-demand SPDX sibling also refreshes an already-present scanner image"
else
    fail "SPDX sibling refresh case failed (see assertion above)"
fi

echo "== firmware/AI sibling cancel: docker-stop-style, not raw docker kill =="
# Regression: _stream_cmd used to send a signal-less `docker
# kill` (immediate SIGKILL, zero grace) when a firmware/AI scan's client
# disconnected, giving the sibling's own cleanup no chance to run. It now
# sends `docker stop -t CANCEL_GRACE_SECONDS`, the same grace every other
# cancel path uses, driven against the real _stream_cmd (not a fake) with a
# fake docker on PATH so the actual argv it constructs is what gets checked.
: > "$FAKE_DOCKER_LOG"
if SBOM_OUTPUT_DIR="$OUT" PATH="$FAKEDOCKER:$PATH" FAKE_DOCKER_LOG="$FAKE_DOCKER_LOG" \
   python3 - "$ROOT_DIR" <<'PY'
import os, sys
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

logs = []
rc = server._stream_cmd(
    ["sh", "-c", "echo hi; sleep 30"],
    logs.append,
    cancel=lambda: True,
    container="fake-container-123",
)
with open(os.environ["FAKE_DOCKER_LOG"]) as fh:
    calls = fh.read()
assert "docker kill" not in calls, calls
assert "docker stop -t %d fake-container-123" % server.CANCEL_GRACE_SECONDS in calls, calls
PY
then
    pass "cancelling a firmware/AI sibling scan emits docker stop, not docker kill"
else
    fail "firmware/AI sibling cancel did not use docker-stop-style argv"
fi

echo "== image download size estimate matches the host docker architecture =="
# _image_download_bytes() used to always read the amd64 entry off a multi-arch
# manifest, regardless of the daemon that would actually pull the image. A
# fake `docker` on PATH stands in both for `docker version` (the daemon's
# reported architecture) and `docker manifest inspect --verbose` (the
# per-platform layer sizes), so this checks host-architecture matching,
# aarch64/x86_64 alias normalization, and the amd64 fallback (a manifest that
# has not published the host's architecture yet, or a daemon that cannot be
# asked) without a real docker or registry.
FAKEDOCKER2="$WORK/fakedockerbin2"; mkdir -p "$FAKEDOCKER2"
MANIFEST_MULTI="$WORK/manifest-multi.json"
cat > "$MANIFEST_MULTI" <<'JSON'
[
  {"Descriptor": {"platform": {"architecture": "amd64", "os": "linux"}},
   "SchemaV2Manifest": {"layers": [{"size": 100000000}]}},
  {"Descriptor": {"platform": {"architecture": "arm64", "os": "linux"}},
   "SchemaV2Manifest": {"layers": [{"size": 222000000}]}}
]
JSON
MANIFEST_SINGLE_AMD64="$WORK/manifest-single-amd64.json"
cat > "$MANIFEST_SINGLE_AMD64" <<'JSON'
{"Descriptor": {"platform": {"architecture": "amd64", "os": "linux"}},
 "SchemaV2Manifest": {"layers": [{"size": 50000000}]}}
JSON
cat > "$FAKEDOCKER2/docker" <<'STUB'
#!/usr/bin/env bash
case "${1:-}" in
  version)
    if [ "${DOCKER_STUB_VERSION_FAIL:-0}" = "1" ]; then
      echo "Error: cannot connect to the Docker daemon" >&2
      exit 1
    fi
    if [ -n "${VERSION_FAIL_ONCE_MARKER:-}" ] && [ ! -f "$VERSION_FAIL_ONCE_MARKER" ]; then
      : > "$VERSION_FAIL_ONCE_MARKER"
      echo "Error: cannot connect to the Docker daemon (not up yet)" >&2
      exit 1
    fi
    echo "${DOCKER_STUB_ARCH:-amd64}"
    exit 0
    ;;
  manifest)
    case "${4:-}" in
      *multi-arch-image*) cat "$MANIFEST_MULTI_FILE" ;;
      *single-arch-image*) cat "$MANIFEST_SINGLE_FILE" ;;
      *) echo '{}' ;;
    esac
    exit 0
    ;;
  *) exit 0 ;;
esac
STUB
chmod +x "$FAKEDOCKER2/docker"

if SBOM_OUTPUT_DIR="$OUT" PATH="$FAKEDOCKER2:$PATH" \
   MANIFEST_MULTI_FILE="$MANIFEST_MULTI" MANIFEST_SINGLE_FILE="$MANIFEST_SINGLE_AMD64" \
   DOCKER_STUB_ARCH=arm64 python3 - "$ROOT_DIR" <<'PY'
import os, sys
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

multi = server._image_download_bytes("ghcr.io/sktelecom/multi-arch-image:latest")
assert multi == 222000000, multi
single = server._image_download_bytes("ghcr.io/sktelecom/single-arch-image:latest")
assert single == 50000000, single
PY
then
    pass "an arm64 daemon gets the arm64 entry, and falls back to the amd64 entry when arm64 was never published"
else
    fail "arm64-daemon size selection did not match expectations"
fi

if SBOM_OUTPUT_DIR="$OUT" PATH="$FAKEDOCKER2:$PATH" \
   MANIFEST_MULTI_FILE="$MANIFEST_MULTI" MANIFEST_SINGLE_FILE="$MANIFEST_SINGLE_AMD64" \
   DOCKER_STUB_ARCH=aarch64 python3 - "$ROOT_DIR" <<'PY'
import os, sys
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

size = server._image_download_bytes("ghcr.io/sktelecom/multi-arch-image:latest")
assert size == 222000000, size
PY
then
    pass "a daemon reporting uname-style aarch64 is normalized to the arm64 manifest entry"
else
    fail "aarch64-to-arm64 normalization did not select the arm64 entry"
fi

if SBOM_OUTPUT_DIR="$OUT" PATH="$FAKEDOCKER2:$PATH" \
   MANIFEST_MULTI_FILE="$MANIFEST_MULTI" MANIFEST_SINGLE_FILE="$MANIFEST_SINGLE_AMD64" \
   DOCKER_STUB_ARCH=x86_64 python3 - "$ROOT_DIR" <<'PY'
import os, sys
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

size = server._image_download_bytes("ghcr.io/sktelecom/multi-arch-image:latest")
assert size == 100000000, size
PY
then
    pass "a daemon reporting uname-style x86_64 is normalized to the amd64 manifest entry"
else
    fail "x86_64-to-amd64 normalization did not select the amd64 entry"
fi

if SBOM_OUTPUT_DIR="$OUT" PATH="$FAKEDOCKER2:$PATH" \
   MANIFEST_MULTI_FILE="$MANIFEST_MULTI" MANIFEST_SINGLE_FILE="$MANIFEST_SINGLE_AMD64" \
   DOCKER_STUB_VERSION_FAIL=1 python3 - "$ROOT_DIR" <<'PY'
import os, sys
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

size = server._image_download_bytes("ghcr.io/sktelecom/multi-arch-image:latest")
assert size == 100000000, size
PY
then
    pass "a daemon that cannot report its architecture falls back to the amd64 entry"
else
    fail "a failed docker version call did not fall back to the amd64 entry"
fi

# The failure above must not be cached: the web UI or desktop app can start
# before Docker Desktop/Colima itself is up, so the first `docker version`
# call can fail transiently. Only a value actually read gets cached; a failed
# call falls back to amd64 for that one call and tries again next time.
if SBOM_OUTPUT_DIR="$OUT" PATH="$FAKEDOCKER2:$PATH" \
   MANIFEST_MULTI_FILE="$MANIFEST_MULTI" MANIFEST_SINGLE_FILE="$MANIFEST_SINGLE_AMD64" \
   VERSION_FAIL_ONCE_MARKER="$WORK/version-fail-once-marker" DOCKER_STUB_ARCH=arm64 \
   python3 - "$ROOT_DIR" <<'PY'
import os, sys
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

first = server._host_docker_architecture()
assert first == "amd64", first
assert server._host_arch_cache is None, server._host_arch_cache

second = server._host_docker_architecture()
assert second == "arm64", second
assert server._host_arch_cache == "arm64", server._host_arch_cache
PY
then
    pass "a docker version call that fails once (daemon not up yet) is not cached, so the next call reads the real architecture"
else
    fail "a transient docker-version failure poisoned the architecture cache with amd64"
fi

# The same failure, one level up: _image_download_bytes() must not cache the
# amd64-guess size it computes while the architecture read is still failing,
# or the process would show that wrong size for this image forever even once
# the daemon comes up.
if SBOM_OUTPUT_DIR="$OUT" PATH="$FAKEDOCKER2:$PATH" \
   MANIFEST_MULTI_FILE="$MANIFEST_MULTI" MANIFEST_SINGLE_FILE="$MANIFEST_SINGLE_AMD64" \
   VERSION_FAIL_ONCE_MARKER="$WORK/version-fail-once-marker-2" DOCKER_STUB_ARCH=arm64 \
   python3 - "$ROOT_DIR" <<'PY'
import os, sys
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

image = "ghcr.io/sktelecom/multi-arch-image:latest"
first = server._image_download_bytes(image)
assert first == 100000000, first  # amd64 guess: the daemon was not up yet
assert image not in server._download_size_cache, server._download_size_cache

second = server._image_download_bytes(image)
assert second == 222000000, second  # daemon is up now: the real arm64 size
assert server._download_size_cache[image] == 222000000, server._download_size_cache
PY
then
    pass "a download-size estimate made while the daemon was not up yet is not cached, and is recomputed correctly once it is"
else
    fail "an amd64 guess from a not-yet-ready daemon was cached as the image's download size"
fi

echo "== supplier VEX verdicts (POST /vex-verdict) =="
# vex_1.0: one finding with a purl (foo), one Trivy resolved no PkgIdentifier
# for (bar) -- exercises both join keys _vex_verdict_index uses.
cat > "$OUT/vex_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","metadata":{"component":{"name":"vex","version":"1.0"}},
 "components":[{"name":"foo","version":"1.0","type":"library","purl":"pkg:npm/foo@1.0"},
               {"name":"bar","version":"2.0","type":"library","bom-ref":"bar-ref"}]}
JSON
cat > "$OUT/vex_1.0_security.json" <<'JSON'
{"Results":[{"Vulnerabilities":[
  {"VulnerabilityID":"CVE-2024-10001","Severity":"HIGH","PkgName":"foo","InstalledVersion":"1.0",
   "PkgIdentifier":{"PURL":"pkg:npm/foo@1.0"}},
  {"VulnerabilityID":"CVE-2024-10002","Severity":"LOW","PkgName":"bar","InstalledVersion":"2.0"}
]}]}
JSON

# -- adversarial cases: none of these may write vex_1.0_vex.json --
bad_id=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Content-Type: application/json" \
    -d '{"cve":"CVE-2024-10001","state":"fixed","purl":"pkg:npm/foo@1.0"}' \
    "$BASE/vex-verdict?id=../../etc/passwd")
[ "$bad_id" = "400" ] && pass "/vex-verdict blocks a traversal scan id (400)" || fail "traversal id returned $bad_id (expected 400)"

missing_scan=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Content-Type: application/json" \
    -d '{"cve":"CVE-2024-10001","state":"fixed","purl":"pkg:npm/foo@1.0"}' \
    "$BASE/vex-verdict?id=vex_nosuchscan_1.0")
[ "$missing_scan" = "404" ] && pass "/vex-verdict 404s for a scan with no _bom.json" || fail "nonexistent scan returned $missing_scan (expected 404)"

bad_json=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Content-Type: application/json" \
    -d '{not json' "$BASE/vex-verdict?id=vex_1.0")
[ "$bad_json" = "400" ] && pass "/vex-verdict rejects malformed JSON (400)" || fail "malformed JSON returned $bad_json (expected 400)"

bad_state=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Content-Type: application/json" \
    -d '{"cve":"CVE-2024-10001","state":"definitely_affected","purl":"pkg:npm/foo@1.0"}' \
    "$BASE/vex-verdict?id=vex_1.0")
[ "$bad_state" = "400" ] && pass "/vex-verdict rejects an unrecognized state (400)" || fail "bad state returned $bad_state (expected 400)"

bad_cve=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Content-Type: application/json" \
    -d '{"cve":"not-an-advisory-id","state":"fixed","purl":"pkg:npm/foo@1.0"}' \
    "$BASE/vex-verdict?id=vex_1.0")
[ "$bad_cve" = "400" ] && pass "/vex-verdict rejects a CVE id outside the known advisory namespaces (400)" || fail "bad cve id returned $bad_cve (expected 400)"

no_identity=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Content-Type: application/json" \
    -d '{"cve":"CVE-2024-10001","state":"fixed"}' "$BASE/vex-verdict?id=vex_1.0")
[ "$no_identity" = "400" ] && pass "/vex-verdict rejects a verdict with neither purl nor pkg+installed (400)" || fail "no component identity returned $no_identity (expected 400)"

big_detail=$(python3 -c "import json; print(json.dumps({'cve':'CVE-2024-10001','state':'fixed','purl':'pkg:npm/foo@1.0','detail':'x'*3000}))")
oversized=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Content-Type: application/json" \
    -d "$big_detail" "$BASE/vex-verdict?id=vex_1.0")
[ "$oversized" = "400" ] && pass "/vex-verdict rejects a detail note over the length cap (400)" || fail "oversized detail returned $oversized (expected 400)"

cross_origin=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Content-Type: application/json" \
    -H "Origin: http://evil.example" \
    -d '{"cve":"CVE-2024-10001","state":"fixed","purl":"pkg:npm/foo@1.0"}' \
    "$BASE/vex-verdict?id=vex_1.0")
[ "$cross_origin" = "403" ] && pass "a cross-site Origin on /vex-verdict is rejected (403)" || fail "cross-site Origin returned $cross_origin (expected 403)"

[ -f "$OUT/vex_1.0_vex.json" ] && fail "an adversarial /vex-verdict request wrote a sidecar anyway" "$(cat "$OUT/vex_1.0_vex.json")" \
    || pass "no _vex.json sidecar was written by any of the rejected requests above"

# -- a real save, then read it back through the same summary the UI consumes --
save_resp=$(curl -fsS -X POST -H "Content-Type: application/json" \
    -d '{"cve":"CVE-2024-10001","state":"not_affected","purl":"pkg:npm/foo@1.0","detail":"not reachable from our code"}' \
    "$BASE/vex-verdict?id=vex_1.0")
echo "$save_resp" | python3 -c "
import sys, json
r = json.load(sys.stdin)
assert r['ok'] is True, r
v = r['verdict']
assert v['state'] == 'not_affected', v
assert v['detail'] == 'not reachable from our code', v
assert v['source'] == 'user', v
assert v['firstRecordedAt'] == v['updatedAt'], v  # first save: identical
" && pass "a valid /vex-verdict save returns the stored record" || fail "save response is wrong" "$save_resp"

# The fallback-keyed CVE (no purl in the Trivy finding) saved by pkg+installed.
curl -fsS -X POST -H "Content-Type: application/json" \
    -d '{"cve":"CVE-2024-10002","state":"under_investigation","pkg":"bar","installed":"2.0"}' \
    "$BASE/vex-verdict?id=vex_1.0" >/dev/null

if curl -fsS "$BASE/scan?id=vex_1.0" 2>/dev/null | python3 -c "
import sys, json
vulns = {v['id']: v for v in json.load(sys.stdin)['security']['vulnerabilities']}
assert vulns['CVE-2024-10001']['vexState'] == 'not_affected', vulns['CVE-2024-10001']
assert vulns['CVE-2024-10001']['vexDetail'] == 'not reachable from our code', vulns['CVE-2024-10001']
assert vulns['CVE-2024-10002']['vexState'] == 'under_investigation', vulns['CVE-2024-10002']
# the vendor Status axis (absent here) and the supplier's own vexState are
# separate fields -- saving one must not invent or touch the other.
assert 'status' not in vulns['CVE-2024-10001'], vulns['CVE-2024-10001']
"; then
    pass "saved verdicts are joined onto the matching vulnerability rows (purl and pkg+installed both)"
curl -fsS "$BASE/scan?id=vex_1.0" 2>/dev/null | python3 -c "
import sys, json
s = json.load(sys.stdin)['security']
assert s['vexCount'] == 2, s
" && pass "the scan summary carries how many judgements are on file (vexCount)" || fail "vexCount missing from the scan summary"
else
    fail "verdicts did not join back onto /scan?id= as expected"
fi

# Editing the same (purl, cve) verdict updates in place -- one record, not two
# -- and keeps the original firstRecordedAt.
first_recorded=$(python3 -c "import json; print(json.load(open('$OUT/vex_1.0_vex.json'))['verdicts'][0]['firstRecordedAt'])")
curl -fsS -X POST -H "Content-Type: application/json" \
    -d '{"cve":"CVE-2024-10001","state":"affected","purl":"pkg:npm/foo@1.0","detail":"reassessed"}' \
    "$BASE/vex-verdict?id=vex_1.0" >/dev/null
if python3 -c "
import json
d = json.load(open('$OUT/vex_1.0_vex.json'))
matching = [v for v in d['verdicts'] if v['cve'] == 'CVE-2024-10001']
assert len(matching) == 1, matching  # updated in place, not appended
v = matching[0]
assert v['state'] == 'affected', v
assert v['detail'] == 'reassessed', v
assert v['firstRecordedAt'] == '$first_recorded', v
assert v['updatedAt'] >= v['firstRecordedAt'], v
"; then
    pass "re-saving the same verdict updates it in place and keeps firstRecordedAt"
else
    fail "re-saving the same verdict duplicated it or lost firstRecordedAt"
fi

# When a request carries both purl and pkg+installed, purl decides the key on
# write, exactly as it does on read (a row is looked up by its own purl first,
# falling back to name+installed only when the row has none). A mismatched
# pkg/installed sent alongside the real purl must not fork off a second record
# or move the join off the purl-keyed one.
curl -fsS -X POST -H "Content-Type: application/json" \
    -d '{"cve":"CVE-2024-10001","state":"fixed","purl":"pkg:npm/foo@1.0","pkg":"someone-elses-name","installed":"9.9.9"}' \
    "$BASE/vex-verdict?id=vex_1.0" >/dev/null
if python3 -c "
import json
d = json.load(open('$OUT/vex_1.0_vex.json'))
matching = [v for v in d['verdicts'] if v['cve'] == 'CVE-2024-10001']
assert len(matching) == 1, matching  # still one record, updated not forked
assert matching[0]['state'] == 'fixed', matching[0]
"; then
    pass "purl and pkg+installed sent together key on purl alone, on write"
else
    fail "sending purl alongside a mismatched pkg+installed forked the record"
fi
if curl -fsS "$BASE/scan?id=vex_1.0" 2>/dev/null | python3 -c "
import sys, json
vulns = {v['id']: v for v in json.load(sys.stdin)['security']['vulnerabilities']}
assert vulns['CVE-2024-10001']['vexState'] == 'fixed', vulns['CVE-2024-10001']
"; then
    pass "the purl-keyed write above still joins back through the purl-keyed read"
else
    fail "the purl-preferring write did not join back on read"
fi

# -- export the judgements as a CycloneDX VEX document (GET /vex-export) --
bad_export_id=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/vex-export?id=../../etc/passwd")
[ "$bad_export_id" = "400" ] && pass "/vex-export blocks a traversal scan id (400)" || fail "traversal id on /vex-export returned $bad_export_id (expected 400)"
no_export_scan=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/vex-export?id=vex_nosuchscan_1.0")
[ "$no_export_scan" = "404" ] && pass "/vex-export 404s for a scan with no _bom.json" || fail "nonexistent scan on /vex-export returned $no_export_scan (expected 404)"
echo '{"bomFormat":"CycloneDX","components":[]}' > "$OUT/vexnone_1.0_bom.json"
no_verdicts=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/vex-export?id=vexnone_1.0")
[ "$no_verdicts" = "404" ] && pass "/vex-export 404s when no judgement was recorded" || fail "scan without judgements on /vex-export returned $no_verdicts (expected 404)"
rm -f "$OUT/vexnone_1.0_bom.json"

# A judgement recorded against a component the SBOM does not contain cannot be
# pointed at anything, so the export must leave it out rather than guess.
curl -fsS -X POST -H "Content-Type: application/json" \
    -d '{"cve":"CVE-2024-10009","state":"affected","pkg":"ghost","installed":"1.0"}' \
    "$BASE/vex-verdict?id=vex_1.0" >/dev/null
export_resp=$(curl -fsS "$BASE/vex-export?id=vex_1.0")
echo "$export_resp" | python3 -c "
import sys, json
r = json.load(sys.stdin)
assert r['name'] == 'vex_1.0_vex.cdx.json', r
# the ghost judgement saved above is reported as left out, not silently dropped
assert r['skipped'] == 1 and r['exported'] >= 2, r
assert any(x['name'] == r['name'] for x in r['results']), r['results']
" && pass "/vex-export names the new artifact and lists it in the results" || fail "/vex-export response is wrong" "$export_resp"
if python3 -c "
import json
d = json.load(open('$OUT/vex_1.0_vex.cdx.json'))
assert d['bomFormat'] == 'CycloneDX' and d['specVersion'] == '1.6', d
vulns = {v['id']: v for v in d['vulnerabilities']}
# CVE-2024-10001 was last saved as fixed, CVE-2024-10002 as under_investigation:
# the exported states are the CycloneDX words, not the UI's.
assert vulns['CVE-2024-10001']['analysis']['state'] == 'resolved', vulns
assert vulns['CVE-2024-10002']['analysis']['state'] == 'in_triage', vulns
assert vulns['CVE-2024-10001']['affects'] == [{'ref': 'pkg:npm/foo@1.0'}], vulns
# every ref resolves inside the document: the referenced components ride along
embedded = {c['bom-ref']: c for c in d['components']}
assert set(embedded) == {'pkg:npm/foo@1.0', 'bar-ref'}, embedded
assert embedded['pkg:npm/foo@1.0']['purl'] == 'pkg:npm/foo@1.0', embedded
assert 'justification' not in vulns['CVE-2024-10001']['analysis'], vulns
assert d['metadata']['component']['name'] == 'vex', d['metadata']
assert 'CVE-2024-10009' not in vulns, vulns  # its component is not in the SBOM
assert vulns['CVE-2024-10002']['affects'] == [{'ref': 'bar-ref'}], vulns
"; then
    pass "the exported VEX maps states to CycloneDX values and points at the scanned components"
else
    fail "the exported VEX document is wrong" "$(cat "$OUT/vex_1.0_vex.cdx.json" 2>/dev/null)"
fi
curl -fsS -X POST -H "Content-Type: application/json" \
    -d '{"cve":"CVE-2024-10001","state":"not_affected","purl":"pkg:npm/foo@1.0","detail":"changed after the first export"}' \
    "$BASE/vex-verdict?id=vex_1.0" >/dev/null
curl -fsS "$BASE/vex-export?id=vex_1.0" >/dev/null
python3 -c "
import json
d = json.load(open('$OUT/vex_1.0_vex.cdx.json'))
v = [x for x in d['vulnerabilities'] if x['id'] == 'CVE-2024-10001'][0]
assert v['analysis']['state'] == 'not_affected' and v['analysis']['detail'] == 'changed after the first export', v
" && pass "exporting again rebuilds the VEX from the current judgements" || fail "the second export did not pick up the changed judgement"

# A judgement whose component is not in the SBOM is the only one on file: nothing
# can be exported, and the caller is told so rather than handed an empty document.
mkdir -p "$OUT/vexonly_1.0"
echo '{"bomFormat":"CycloneDX","components":[{"name":"foo","version":"1.0","type":"library","bom-ref":"foo"}]}' > "$OUT/vexonly_1.0/vexonly_1.0_bom.json"
echo '{"verdicts":[{"cve":"CVE-2024-10009","state":"affected","pkg":"ghost","installed":"1.0"}]}' > "$OUT/vexonly_1.0/vexonly_1.0_vex.json"
none_matched=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/vex-export?id=vexonly_1.0")
[ "$none_matched" = "422" ] && pass "/vex-export answers 422 when no judgement matches a component" || fail "unmatched-only export returned $none_matched (expected 422)"
[ -f "$OUT/vexonly_1.0/vexonly_1.0_vex.cdx.json" ] && fail "a 422 export left a document behind" || pass "a 422 export writes no document"

# The run-folder layout (what real scans produce), with a serialNumber and a
# Maven-style group:artifact finding name that the SBOM carries as group + name.
mkdir -p "$OUT/vexrun_1.0"
cat > "$OUT/vexrun_1.0/vexrun_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","serialNumber":"urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79","version":1,
 "metadata":{"component":{"name":"vexrun","version":"1.0","type":"application","bom-ref":"root"}},
 "components":[{"group":"org.apache.logging.log4j","name":"log4j-core","version":"2.14.1","type":"library","bom-ref":"m1"}]}
JSON
echo '{"verdicts":[{"cve":"CVE-2021-44228","state":"fixed","pkg":"org.apache.logging.log4j:log4j-core","installed":"2.14.1"}]}' > "$OUT/vexrun_1.0/vexrun_1.0_vex.json"
run_resp=$(curl -fsS "$BASE/vex-export?id=vexrun_1.0")
echo "$run_resp" | python3 -c "
import sys, json
r = json.load(sys.stdin)
assert r['exported'] == 1 and r['skipped'] == 0, r
assert any(x['name'] == 'vexrun_1.0_vex.cdx.json' for x in r['results']), r['results']
d = json.load(open('$OUT/vexrun_1.0/vexrun_1.0_vex.cdx.json'))
assert d['vulnerabilities'][0]['affects'] == [{'ref': 'm1'}], d
assert d['components'][0]['group'] == 'org.apache.logging.log4j', d
assert d['specVersion'] == '1.6', d['specVersion']
" && pass "run-folder export matches a Maven group:artifact finding and stays self-contained" || fail "run-folder export is wrong" "$run_resp"
# A 1.7 SBOM (--spec-version 1.7) gets a 1.7 VEX: the document copies its
# root component whole, which may carry fields 1.6 does not have (the other
# components keep only type, bom-ref, group, name, version and purl).
jq '.specVersion = "1.7"' "$OUT/vexrun_1.0/vexrun_1.0_bom.json" > "$WORK/vexrun17.json" \
    && mv "$WORK/vexrun17.json" "$OUT/vexrun_1.0/vexrun_1.0_bom.json"
curl -fsS "$BASE/vex-export?id=vexrun_1.0" >/dev/null
[ "$(jq -r .specVersion "$OUT/vexrun_1.0/vexrun_1.0_vex.cdx.json" 2>/dev/null)" = "1.7" ] \
    && pass "the VEX of a 1.7 SBOM is CycloneDX 1.7" \
    || fail "VEX of a 1.7 SBOM is $(jq -r .specVersion "$OUT/vexrun_1.0/vexrun_1.0_vex.cdx.json" 2>&1)"
rm -rf "$OUT/vexonly_1.0" "$OUT/vexrun_1.0"

cross_export=$(curl -s -o /dev/null -w '%{http_code}' -H "Origin: http://evil.example" "$BASE/vex-export?id=vex_1.0")
[ "$cross_export" = "403" ] && pass "a cross-site Origin on /vex-export is rejected (403)" || fail "cross-site Origin on /vex-export returned $cross_export (expected 403)"

# -- import a supplier's VEX document (POST /vex-import) --
post_vex() { curl -s -o "${2:-/dev/null}" -w '%{http_code}' -X POST -H "Content-Type: application/json" --data-binary "$1" "$BASE/vex-import?id=${3:-vex_1.0}"; }
[ "$(post_vex '{}' /dev/null '../../etc/passwd')" = "400" ] && pass "/vex-import blocks a traversal scan id (400)" || fail "traversal id on /vex-import"
[ "$(post_vex '{}' /dev/null vex_nosuchscan_1.0)" = "404" ] && pass "/vex-import 404s for a scan with no _bom.json" || fail "nonexistent scan on /vex-import"
[ "$(post_vex '{not json')" = "400" ] && pass "/vex-import rejects malformed JSON (400)" || fail "malformed JSON on /vex-import"
[ "$(post_vex '{"bomFormat":"SPDX"}')" = "400" ] && pass "/vex-import rejects a document that is not CycloneDX VEX (400)" || fail "non-CycloneDX body on /vex-import"
head -c 4300000 /dev/zero | tr '\0' 'x' > "$WORK/big-vex.txt"
big=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Content-Type: application/json" --data-binary "@$WORK/big-vex.txt" "$BASE/vex-import?id=vex_1.0")
[ "$big" = "413" ] && pass "/vex-import rejects a body over the size cap (413)" || fail "oversized body on /vex-import returned $big (expected 413)"
cross_import=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Origin: http://evil.example" -H "Content-Type: application/json" -d '{}' "$BASE/vex-import?id=vex_1.0")
[ "$cross_import" = "403" ] && pass "a cross-site Origin on /vex-import is rejected (403)" || fail "cross-site Origin on /vex-import returned $cross_import (expected 403)"

# A VEX for another product: refused, nothing written.
other='{"bomFormat":"CycloneDX","metadata":{"component":{"name":"someone-else","version":"1.0"}},"vulnerabilities":[{"id":"CVE-2024-10001","analysis":{"state":"not_affected"},"affects":[{"ref":"pkg:npm/foo@1.0"}]}]}'
mismatch=$(post_vex "$other" "$WORK/mismatch.json")
if [ "$mismatch" = "409" ] && python3 -c "
import json; r = json.load(open('$WORK/mismatch.json'))
assert r['vexProduct'].startswith('someone-else') and r['scanProduct'].startswith('vex'), r"; then
    pass "/vex-import refuses a VEX for a different product (409) and names both"
else
    fail "different-product VEX returned $mismatch (expected 409)" "$(cat "$WORK/mismatch.json")"
fi
[ -f "$OUT/vex_1.0_vex_imported.json" ] && fail "a refused import wrote a file" || pass "a refused import writes nothing"

# Nothing in the document applies to this SBOM: 422, nothing written.
none='{"bomFormat":"CycloneDX","metadata":{"component":{"name":"vex","version":"1.0"}},"components":[{"bom-ref":"g","name":"ghost","version":"1","purl":"pkg:npm/ghost@1"}],"vulnerabilities":[{"id":"CVE-2024-10001","analysis":{"state":"not_affected"},"affects":[{"ref":"g"}]}]}'
[ "$(post_vex "$none")" = "422" ] && pass "/vex-import answers 422 when no statement matches a component" || fail "no-match VEX on /vex-import"
[ -f "$OUT/vex_1.0_vex_imported.json" ] && fail "a 422 import wrote a file" || pass "a 422 import writes nothing"

# A real one: the supplier says CVE-2024-10001 does not affect foo, in CycloneDX words.
good='{"bomFormat":"CycloneDX","specVersion":"1.6","serialNumber":"urn:uuid:11111111-1111-1111-1111-111111111111","version":1,"metadata":{"component":{"name":"VEX","version":"1.0"}},"components":[{"bom-ref":"a","name":"foo","version":"1.0","purl":"pkg:npm/foo@1.0?arch=x"},{"bom-ref":"g","name":"ghost","version":"1","purl":"pkg:npm/ghost@1"}],"vulnerabilities":[{"id":"CVE-2024-10001","analysis":{"state":"not_affected","justification":"code_not_reachable","detail":"never called"},"affects":[{"ref":"a"},{"ref":"g"}]},{"id":"CVE-2024-10002","analysis":{"state":"weird"},"affects":[{"ref":"a"}]}]}'
imp=$(post_vex "$good" "$WORK/import.json")
if [ "$imp" = "200" ] && python3 -c "
import json; r = json.load(open('$WORK/import.json'))
assert r['imported'] == 1 and r['unmatched'] == 1 and r['ignored'] == 1, r
assert r['statements'][0]['state'] == 'not_affected' and r['statements'][0]['purl'] == 'pkg:npm/foo@1.0', r
assert any(x['name'] == 'vex_1.0_vex_imported.json' for x in r['results']), r['results']"; then
    pass "/vex-import keeps the statements that match, counts the rest, and lists the file"
else
    fail "valid VEX import is wrong ($imp)" "$(cat "$WORK/import.json")"
fi
if curl -fsS "$BASE/scan?id=vex_1.0" 2>/dev/null | python3 -c "
import sys, json
vulns = {v['id']: v for v in json.load(sys.stdin)['security']['vulnerabilities']}
row = vulns['CVE-2024-10001']
# the received statement is its own field: the user's own judgement is untouched
assert row['vexReceived']['state'] == 'not_affected', row
assert row['vexReceived']['justification'] == 'code_not_reachable', row
assert row['vexReceived']['detail'] == 'never called', row
assert row['vexState'] == 'not_affected', row  # the earlier own judgement (last saved above)
assert 'vexReceived' not in vulns['CVE-2024-10002'], vulns['CVE-2024-10002']
"; then
    pass "a received statement shows on its row beside, not instead of, the user's own judgement"
else
    fail "received statement did not join onto /scan?id= as expected"
fi
python3 -c "
import json
d = json.load(open('$OUT/vex_1.0_vex.json'))
assert all(v.get('source') == 'user' for v in d['verdicts']), d
" && pass "importing left the user's own judgements file untouched" || fail "importing changed _vex.json"

# Importing again replaces the received file rather than adding to it.
again='{"bomFormat":"CycloneDX","metadata":{"component":{"name":"vex","version":"1.0"}},"components":[{"bom-ref":"b","name":"bar","version":"2.0"}],"vulnerabilities":[{"id":"CVE-2024-10002","analysis":{"state":"resolved"},"affects":[{"ref":"b"}]}]}'
[ "$(post_vex "$again")" = "200" ] && curl -fsS "$BASE/scan?id=vex_1.0" 2>/dev/null | python3 -c "
import sys, json
vulns = {v['id']: v for v in json.load(sys.stdin)['security']['vulnerabilities']}
assert vulns['CVE-2024-10002']['vexReceived']['state'] == 'fixed', vulns['CVE-2024-10002']
assert 'vexReceived' not in vulns['CVE-2024-10001'], vulns['CVE-2024-10001']
" && pass "a second import replaces the first, and a name-only component matches by name and version" || fail "second import did not replace the first"

# -- hostile and awkward documents: none may reach a 500 --
weird='{"bomFormat":"CycloneDX","metadata":{"component":{"name":"vex","version":"1.0"}},"components":[{"name":5,"version":{"a":1},"purl":{"p":1},"bom-ref":["x"]},{"name":"foo","version":"1.0","purl":"pkg:npm/foo@1.0","bom-ref":"a"}],"vulnerabilities":[{"id":"CVE-2024-10001","analysis":{"state":["not_affected"]},"affects":[{"ref":"a"}]},{"id":"CVE-2024-10002","analysis":{"state":"resolved"},"affects":[{"ref":"a"}]},{"id":"CVE-2024-10003","analysis":{"state":"resolved"}}]}'
weird_code=$(post_vex "$weird" "$WORK/weird.json")
if [ "$weird_code" = "200" ] && python3 -c "
import json; r = json.load(open('$WORK/weird.json'))
assert r['imported'] == 1 and r['ignored'] == 2, r  # wrong-typed state, and a statement with no affects"; then
    pass "wrong-typed fields and a statement with no affects are counted as ignored, never a 500"
else
    fail "awkward VEX document returned $weird_code" "$(cat "$WORK/weird.json")"
fi
# Sent from a file: a single 200 KB argument is over Linux's per-argument limit.
python3 -c "print('['*100000 + ']'*100000)" > "$WORK/deep.json"
deep=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Content-Type: application/json" --data-binary "@$WORK/deep.json" "$BASE/vex-import?id=vex_1.0")
[ "$deep" = "400" ] && pass "a deeply nested body is refused as invalid (400), not a 500" || fail "deeply nested body on /vex-import returned $deep (expected 400)"

# A VEX for the scanned image of a run recorded as an IMAGE scan names the
# scan target, not the product root: it is accepted, read by the run's mode
# (not the server's own MODE). The same SBOM recorded as ANALYZE refuses it.
for vt in vimg_1.0:IMAGE vana_1.0:ANALYZE; do
    vt_run=${vt%%:*}; mkdir -p "$OUT/$vt_run"
    # Each run its own bytes: the mode is recorded by the SBOM's digest.
    cat > "$OUT/$vt_run/${vt_run}_bom.json" <<JSON
{"bomFormat":"CycloneDX","specVersion":"1.6","serialNumber":"urn:bomlens:test:$vt_run",
 "metadata":{"component":{"type":"container","name":"shop","version":"2.0","bom-ref":"bomlens-root:shop@2.0"}},
 "components":[
   {"type":"container","name":"alpine","version":"3.18","bom-ref":"img","purl":"pkg:oci/alpine@sha256%3Aabc","properties":[{"name":"bomlens:scan-target","value":"true"}]},
   {"type":"library","name":"musl","version":"1.2","bom-ref":"musl","purl":"pkg:apk/alpine/musl@1.2"}],
 "dependencies":[{"ref":"bomlens-root:shop@2.0","dependsOn":["img"]},{"ref":"img","dependsOn":["musl"]}]}
JSON
    SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" "$OUT/$vt_run" "${vt##*:}" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
server.write_scanmeta(sys.argv[2], {"source": "image", "mode": sys.argv[3]})
server.record_file_mode(server.run_file(os.path.basename(sys.argv[2]), "_bom.json"), sys.argv[3])
PY
done
img_vex='{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"container","name":"alpine","version":"3.18"}},"components":[{"bom-ref":"m","name":"musl","version":"1.2","purl":"pkg:apk/alpine/musl@1.2"}],"vulnerabilities":[{"id":"CVE-2024-10001","analysis":{"state":"not_affected","justification":"code_not_reachable"},"affects":[{"ref":"m"}]}]}'
vimg=$(post_vex "$img_vex" "$WORK/vimg.json" vimg_1.0)
vana=$(post_vex "$img_vex" "$WORK/vana.json" vana_1.0)
[ "$vimg" = "200" ] && [ "$vana" = "409" ] \
    && pass "/vex-import accepts a VEX for the scanned image of an IMAGE run, and refuses it for the same SBOM received (ANALYZE)" \
    || fail "/vex-import of a VEX for the scan target: IMAGE=$vimg ANALYZE=$vana" "$(cat "$WORK/vimg.json" "$WORK/vana.json" 2>/dev/null)"
rm -rf "$OUT/vimg_1.0" "$OUT/vana_1.0"

# Trivy-shaped row without a purl (a CPE match) against an SBOM component that has one:
# the statement is stored with both keys, so the row still shows it.
mkdir -p "$OUT/vexasym_1.0"
echo '{"bomFormat":"CycloneDX","metadata":{"component":{"name":"vexasym","version":"1.0","type":"application","bom-ref":"root"}},"components":[{"name":"openssl","version":"3.0.0","type":"library","purl":"pkg:generic/openssl@3.0.0","bom-ref":"o"}]}' > "$OUT/vexasym_1.0/vexasym_1.0_bom.json"
echo '{"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-2024-3333","Severity":"HIGH","PkgName":"openssl","InstalledVersion":"3.0.0","PkgIdentifier":{}},{"VulnerabilityID":"CVE-2024-4444","Severity":"LOW","PkgName":"zlib","InstalledVersion":"1.0","PkgIdentifier":{"PURL":"pkg:generic/zlib@1.0"}}]}]}' > "$OUT/vexasym_1.0/vexasym_1.0_security.json"
asym='{"bomFormat":"CycloneDX","metadata":{"component":{"name":"vexasym","version":"1.0","bom-ref":"prod"}},"components":[{"bom-ref":"o","name":"openssl","version":"3.0.0","purl":"pkg:generic/openssl@3.0.0"}],"vulnerabilities":[{"id":"CVE-2024-3333","analysis":{"state":"not_affected"},"affects":[{"ref":"o"}]},{"id":"CVE-2024-4444","analysis":{"state":"not_affected","detail":"product does not ship it"},"affects":[{"ref":"prod"}]}]}'
[ "$(post_vex "$asym" /dev/null vexasym_1.0)" = "200" ] && curl -fsS "$BASE/scan?id=vexasym_1.0" 2>/dev/null | python3 -c "
import sys, json
vulns = {v['id']: v for v in json.load(sys.stdin)['security']['vulnerabilities']}
assert vulns['CVE-2024-3333']['vexReceived']['state'] == 'not_affected', vulns['CVE-2024-3333']
# a product-level statement covers a finding that has no statement of its own
assert vulns['CVE-2024-4444']['vexReceived']['detail'] == 'product does not ship it', vulns['CVE-2024-4444']
" && pass "a purl-less finding matches its component by name and version, and a product-level statement covers the rest" || fail "purl-less finding or product-level statement did not show on its row"
rm -rf "$OUT/vexasym_1.0"

# The scanned SBOM is not held to the received document's size cap.
python3 -c "
import json
comps = [{'name': 'p%d' % i, 'version': '1', 'type': 'library', 'purl': 'pkg:npm/p%d@1' % i, 'bom-ref': 'p%d' % i, 'description': 'x' * 200} for i in range(36000)]
json.dump({'bomFormat': 'CycloneDX', 'metadata': {'component': {'name': 'bigsbom', 'version': '1'}}, 'components': comps}, open('$OUT/bigsbom_1_bom.json', 'w'))
"
bigsize=$(wc -c < "$OUT/bigsbom_1_bom.json")
[ "$bigsize" -gt 8388608 ] || fail "fixture SBOM is not over 8 MiB ($bigsize)"
[ "$(post_vex '{"bomFormat":"CycloneDX","metadata":{"component":{"name":"bigsbom","version":"1"}},"components":[{"bom-ref":"x","name":"p1","version":"1","purl":"pkg:npm/p1@1"}],"vulnerabilities":[{"id":"CVE-2024-1","analysis":{"state":"resolved"},"affects":[{"ref":"x"}]}]}' /dev/null bigsbom_1)" = "200" ] \
    && pass "an SBOM over 8 MiB still accepts a VEX import" || fail "a large scanned SBOM broke /vex-import"
rm -f "$OUT/bigsbom_1_bom.json" "$OUT/bigsbom_1_vex_imported.json"

# A document that would add more statements than the cap is refused.
python3 -c "
import json
vulns = [{'id': 'CVE-2024-%d' % i, 'analysis': {'state': 'resolved'}, 'affects': [{'ref': 'prod'}]} for i in range(20001)]
json.dump({'bomFormat': 'CycloneDX', 'metadata': {'component': {'name': 'vex', 'version': '1.0', 'bom-ref': 'prod'}}, 'vulnerabilities': vulns}, open('$WORK/many.json', 'w'))
"
many=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Content-Type: application/json" --data-binary "@$WORK/many.json" "$BASE/vex-import?id=vex_1.0")
[ "$many" = "413" ] && pass "a document with too many statements is refused (413)" || fail "over-cap statement count returned $many (expected 413)"

curl -fsS -X POST "$BASE/scan-delete?id=vex_1.0" >/dev/null 2>&1
[ -f "$OUT/vex_1.0_vex.json" ] && fail "/scan-delete left the VEX sidecar behind" \
    || pass "/scan-delete removes the VEX verdict sidecar along with the rest of the scan"
[ -f "$OUT/vex_1.0_vex_imported.json" ] && fail "/scan-delete left the received VEX behind" \
    || pass "/scan-delete removes the received VEX file too"
[ -f "$OUT/vex_1.0_vex.cdx.json" ] && fail "/scan-delete left the exported VEX behind" \
    || pass "/scan-delete removes the exported VEX document too"

echo "== external vulnerability lookup (GET /advisory, GET /package-advisories) =="
# Three dedicated server instances so these tests never touch the real
# api.osv.dev: one backed by a canned stub (success paths + input validation,
# which must 400 before any request would be dispatched), one with the
# feature off, one pointed at an address that refuses the connection outright
# (the offline path, distinct from "OSV said no").
cat > "$WORK/osv-stub.py" <<'STUBPY'
import json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(sys.argv[1])
VULNS = {
    "CVE-TEST-CVSS3": {
        "id": "CVE-TEST-CVSS3", "summary": "cvss3 test", "details": "d" * 50,
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "references": [{"url": "https://example.com/%d" % i} for i in range(20)],
        "aliases": ["GHSA-xxxx"], "modified": "2024-01-01T00:00:00Z", "published": "2023-01-01T00:00:00Z",
        "affected": [{"package": {"ecosystem": "npm", "name": "foo"},
                      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.0"}]}]}],
    },
    "CVE-TEST-DBSEV": {
        "id": "CVE-TEST-DBSEV", "summary": "db severity test",
        "database_specific": {"severity": "CRITICAL"},
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L"}],
    },
    "CVE-TEST-CVSS4": {
        "id": "CVE-TEST-CVSS4", "summary": "cvss4 only",
        "severity": [{"type": "CVSS_V4",
                      "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}],
    },
    "CVE-TEST-LONG": {
        "id": "CVE-TEST-LONG", "summary": "long test", "details": "x" * 5000,
        "references": [{"url": "https://example.com/%d" % i} for i in range(50)],
    },
}
QUERY = {
    "pkg-with-more-pages": {"vulns": [VULNS["CVE-TEST-CVSS3"]], "next_page_token": "abc"},
    "pkg-clean": {"vulns": []},
}

class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body):
        b = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if self.path.startswith("/v1/vulns/"):
            v = VULNS.get(self.path[len("/v1/vulns/"):])
            self._send(200, v) if v else self._send(404, {"code": 5, "message": "not found"})
        else:
            self._send(404, {})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        name = (body.get("package") or {}).get("name")
        self._send(200, QUERY.get(name, {"vulns": []}))

    def log_message(self, fmt, *args):
        pass

ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
STUBPY

OSVSTUB_PORT=$((PORT + 2))
python3 "$WORK/osv-stub.py" "$OSVSTUB_PORT" > "$WORK/osv-stub.log" 2>&1 &
OSVSTUB_PID=$!
disown "$OSVSTUB_PID" 2>/dev/null || true

PORT3=$((PORT + 3)); BASE3="http://127.0.0.1:${PORT3}"; OUT3="$WORK/out3"; mkdir -p "$OUT3"
OSV_API_BASE="http://127.0.0.1:${OSVSTUB_PORT}" SBOM_OUTPUT_DIR="$OUT3" UI_PORT="$PORT3" \
    python3 "$SERVER" > "$WORK/server3.log" 2>&1 &
SRV3_PID=$!
disown "$SRV3_PID" 2>/dev/null || true

PORT4=$((PORT + 4)); BASE4="http://127.0.0.1:${PORT4}"; OUT4="$WORK/out4"; mkdir -p "$OUT4"
EXTERNAL_LOOKUP=false OSV_API_BASE="http://127.0.0.1:1" SBOM_OUTPUT_DIR="$OUT4" UI_PORT="$PORT4" \
    python3 "$SERVER" > "$WORK/server4.log" 2>&1 &
SRV4_PID=$!
disown "$SRV4_PID" 2>/dev/null || true

PORT5=$((PORT + 5)); BASE5="http://127.0.0.1:${PORT5}"; OUT5="$WORK/out5"; mkdir -p "$OUT5"
OSV_API_BASE="http://127.0.0.1:1" SBOM_OUTPUT_DIR="$OUT5" UI_PORT="$PORT5" \
    python3 "$SERVER" > "$WORK/server5.log" 2>&1 &
SRV5_PID=$!
disown "$SRV5_PID" 2>/dev/null || true

cleanup_osv() {
    for p in "$OSVSTUB_PID" "$SRV3_PID" "$SRV4_PID" "$SRV5_PID"; do
        [ -n "$p" ] && kill "$p" 2>/dev/null
    done
}
trap 'cleanup_osv; cleanup2; cleanup' EXIT

ready3=0
for _ in $(seq 1 30); do
    if curl -fsS "$BASE3/capabilities" >/dev/null 2>&1; then ready3=1; break; fi
    kill -0 "$SRV3_PID" 2>/dev/null || { echo "[ERROR] lookup server exited early:"; cat "$WORK/server3.log"; exit 1; }
    sleep 0.3
done
[ "$ready3" = 1 ] && pass "OSV-stub-backed server is up" || { fail "OSV-stub-backed server did not become ready" "$(tail -5 "$WORK/server3.log")"; exit 1; }
for base in "$BASE4" "$BASE5"; do
    ok=0
    for _ in $(seq 1 30); do
        if curl -fsS "$base/capabilities" >/dev/null 2>&1; then ok=1; break; fi
        sleep 0.3
    done
    [ "$ok" = 1 ] || { fail "server at $base did not become ready"; exit 1; }
done

echo "-- input validation (400 before any OSV request is made) --"
code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE3/advisory?id=../../etc/passwd")
[ "$code" = "400" ] && pass "/advisory rejects a traversal id" || fail "/advisory traversal id returned $code (expected 400)"
code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE3/advisory?id=")
[ "$code" = "400" ] && pass "/advisory rejects an empty id" || fail "/advisory empty id returned $code (expected 400)"
code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE3/advisory?id=CVE-$(printf '1%.0s' $(seq 1 70))")
[ "$code" = "400" ] && pass "/advisory rejects an id over 64 chars" || fail "/advisory long id returned $code (expected 400)"
code=$(curl -s -o /dev/null -w '%{http_code}' -G "$BASE3/advisory" --data-urlencode $'id=CVE-2021-44228\r\nX-Injected: 1')
[ "$code" = "400" ] && pass "/advisory rejects an id with CR/LF" || fail "/advisory CRLF id returned $code (expected 400)"
code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE3/advisory?id=UNKNOWN-1234")
[ "$code" = "400" ] && pass "/advisory rejects an id with an unrecognized prefix" || fail "/advisory unknown-prefix id returned $code (expected 400)"
code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE3/package-advisories?ecosystem=bogus&name=lodash&version=4.17.20")
[ "$code" = "400" ] && pass "/package-advisories rejects an unknown ecosystem slug" || fail "/package-advisories bogus ecosystem returned $code (expected 400)"
code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE3/package-advisories?ecosystem=npm&name=lodash")
[ "$code" = "400" ] && pass "/package-advisories rejects a missing required parameter" || fail "/package-advisories missing version returned $code (expected 400)"
code=$(curl -s -o /dev/null -w '%{http_code}' -G "$BASE3/package-advisories" --data-urlencode "ecosystem=npm" --data-urlencode $'name=lo\x01dash' --data-urlencode "version=1.0.0")
[ "$code" = "400" ] && pass "/package-advisories rejects a control character in name" || fail "/package-advisories control-char name returned $code (expected 400)"

echo "-- disabled feature: 403 with no OSV request ever attempted --"
if curl -fsS "$BASE4/capabilities" 2>/dev/null | python3 -c "import sys,json;assert json.load(sys.stdin)['externalLookup'] is False" 2>/dev/null; then
    pass "/capabilities reports externalLookup false when EXTERNAL_LOOKUP=false"
else
    fail "/capabilities externalLookup should be false"
fi
code=$(curl -s --max-time 3 -o /dev/null -w '%{http_code}' "$BASE4/advisory?id=CVE-2021-44228")
[ "$code" = "403" ] && pass "/advisory is disabled (403) and OSV_API_BASE (unreachable) is never contacted" || fail "/advisory disabled returned $code (expected 403)"
code=$(curl -s --max-time 3 -o /dev/null -w '%{http_code}' "$BASE4/package-advisories?ecosystem=npm&name=lodash&version=4.17.20")
[ "$code" = "403" ] && pass "/package-advisories is disabled (403)" || fail "/package-advisories disabled returned $code (expected 403)"

echo "-- offline: connection refused surfaces as 503, fast --"
code=$(curl -s --max-time 3 -o "$WORK/osv-offline-body" -w '%{http_code}' "$BASE5/advisory?id=CVE-2021-44228")
if [ "$code" = "503" ] && grep -q '"offline"' "$WORK/osv-offline-body"; then
    pass "/advisory reports offline (503) when OSV cannot be reached, well under the timeout"
else
    fail "/advisory offline path returned $code" "$(cat "$WORK/osv-offline-body")"
fi

echo "-- successful lookups against the OSV stub --"
body=$(curl -fsS "$BASE3/advisory?id=CVE-TEST-CVSS3" 2>/dev/null)
if echo "$body" | python3 -c "
import sys, json
d = json.load(sys.stdin)
assert d['found'] is True, d
assert d['severity'] == 'CRITICAL', d
assert d['cvss'] == 9.8, d
assert d['cvssVector'] == 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', d
assert d['source'] == 'osv', d
assert len(d['refs']) == 12, d
"; then
    pass "/advisory computes a CVSS 3.1 base score from OSV's vector"
else
    fail "/advisory CVSS_V3 score computation failed" "$body"
fi

body=$(curl -fsS "$BASE3/advisory?id=CVE-TEST-DBSEV" 2>/dev/null)
if echo "$body" | python3 -c "
import sys, json
d = json.load(sys.stdin)
assert d['severity'] == 'CRITICAL', d
assert d['cvss'] is None, d
"; then
    pass "/advisory prefers database_specific.severity over a computed score"
else
    fail "/advisory database_specific.severity priority failed" "$body"
fi

body=$(curl -fsS "$BASE3/advisory?id=CVE-TEST-CVSS4" 2>/dev/null)
if echo "$body" | python3 -c "
import sys, json
d = json.load(sys.stdin)
assert d['severity'] == 'UNKNOWN', d
assert d['cvss'] is None, d
assert d['cvssVector'].startswith('CVSS:4.0'), d
"; then
    pass "/advisory leaves cvss null for a CVSS_V4-only vector, but keeps the vector"
else
    fail "/advisory CVSS_V4-only handling failed" "$body"
fi

body=$(curl -fsS "$BASE3/advisory?id=CVE-2099-00000" 2>/dev/null)
if echo "$body" | python3 -c "
import sys, json
d = json.load(sys.stdin)
assert d == {'id': 'CVE-2099-00000', 'found': False, 'source': 'osv'}, d
"; then
    pass "/advisory turns an OSV 404 into a normal found:false result, not an error"
else
    fail "/advisory 404 handling failed" "$body"
fi

body=$(curl -fsS "$BASE3/advisory?id=CVE-TEST-LONG" 2>/dev/null)
if echo "$body" | python3 -c "
import sys, json
d = json.load(sys.stdin)
assert len(d['description']) == 600, len(d['description'])
assert len(d['refs']) == 12, len(d['refs'])
"; then
    pass "/advisory caps description and refs length"
else
    fail "/advisory length caps failed" "$body"
fi

body=$(curl -fsS "$BASE3/package-advisories?ecosystem=npm&name=pkg-with-more-pages&version=1.0.0" 2>/dev/null)
if echo "$body" | python3 -c "
import sys, json
d = json.load(sys.stdin)
assert d['found'] is True, d
assert len(d['items']) == 1, d
assert d['truncated'] is True, d
"; then
    pass "/package-advisories reports truncated:true when OSV returns a next_page_token"
else
    fail "/package-advisories truncation flag failed" "$body"
fi

body=$(curl -fsS "$BASE3/package-advisories?ecosystem=npm&name=pkg-clean&version=1.0.0" 2>/dev/null)
if echo "$body" | python3 -c "
import sys, json
d = json.load(sys.stdin)
assert d == {'found': False, 'items': [], 'truncated': False}, d
"; then
    pass "/package-advisories reports found:false with no vulnerabilities"
else
    fail "/package-advisories clean-package handling failed" "$body"
fi

echo "== stale upload sweep: really wired to GET /scans and POST /upload, not just callable =="
# Every assertion above calls _sweep_stale_uploads() directly. This is the
# black-box check that the two real HTTP endpoints actually reach it: a
# pre-aged upload dir created before its server even starts (no need to wait
# out the real TTL), then one real curl call. Each endpoint gets its OWN
# freshly started server so the 5-minute sweep throttle -- a module-global
# that starts at 0 for a brand new process -- can never make the second
# server's first sweep call a no-op regardless of what the first one did.
#
# $1 = port offset, $2 = "scans" or "upload"; PASS/FAIL directly via pass/fail.
sweep_wiring_check() {
    local port out token srv_pid rdy curl_out curl_rc swept
    port="$((PORT + $1))"
    out="$WORK/out$1"
    token="ffeeddccbbaa99887766554433221100"
    mkdir -p "$out/.uploads/$token"
    : > "$out/.uploads/$token/f"
    python3 - "$out/.uploads/$token" <<'PY'
import os, sys, time
old = time.time() - 7200
os.utime(sys.argv[1], (old, old))
PY
    SBOM_OUTPUT_DIR="$out" UI_PORT="$port" SBOM_UPLOAD_TTL_HOURS=1 \
        python3 "$SERVER" > "$WORK/server$1.log" 2>&1 &
    srv_pid=$!
    disown "$srv_pid" 2>/dev/null || true
    rdy=0
    for _ in $(seq 1 30); do
        if curl -fsS "http://127.0.0.1:${port}/capabilities" >/dev/null 2>&1; then rdy=1; break; fi
        kill -0 "$srv_pid" 2>/dev/null || break
        sleep 0.3
    done
    if [ "$rdy" != 1 ]; then
        fail "wiring-test server (port offset $1) did not start" "$(cat "$WORK/server$1.log" 2>/dev/null)"
        kill "$srv_pid" 2>/dev/null
        return
    fi
    if [ "$2" = "scans" ]; then
        curl_out=$(curl -sS -w '\nHTTP_CODE=%{http_code}' "http://127.0.0.1:${port}/scans" 2>&1)
    else
        curl_out=$(curl -sS -w '\nHTTP_CODE=%{http_code}' -F "kind=zip" -F "file=@$SERVER;filename=x.zip" \
            "http://127.0.0.1:${port}/upload?kind=zip" 2>&1)
    fi
    curl_rc=$?
    # Deliberately runs AFTER self._send() (so a large rmtree never delays the
    # response), which means curl returning is not proof the sweep has run
    # yet -- the client can see the full response body before the server
    # thread gets past that line. Poll briefly instead of checking once.
    swept=0
    for _ in $(seq 1 20); do
        [ -d "$out/.uploads/$token" ] || { swept=1; break; }
        sleep 0.1
    done
    if [ "$swept" = 1 ]; then
        pass "a real HTTP call to $2 sweeps a pre-aged stale upload"
    else
        fail "a real HTTP GET/POST to $2 did not sweep a real pre-aged stale upload" \
            "curl exit=$curl_rc: $curl_out"
    fi
    kill "$srv_pid" 2>/dev/null
}
sweep_wiring_check 6 scans
sweep_wiring_check 7 upload

echo "== Android SDK image: status, consent gate, build stream, scan preflight (fake docker) =="
# A stand-in `docker` on PATH: `image inspect` succeeds only for a name whose marker
# file exists; `build` prints step lines, then marks the -t name as present, fails
# (when fakedocker/fail exists) or runs long (when fakedocker/slow exists) so cancel can be tried.
AND_PORT="$((PORT + 20))"
AND_BASE="http://127.0.0.1:${AND_PORT}"
FAKE="$WORK/fakedocker"; mkdir -p "$FAKE/bin" "$FAKE/images" "$WORK/android-recipe" "$WORK/android-state" "$WORK/android-out"
echo "FROM scratch" > "$WORK/android-recipe/Dockerfile"
: > "$WORK/fake.sock"
cat > "$FAKE/bin/docker" <<'FAKEDOCKER'
#!/bin/bash
F="$(dirname "$0")/.."
case "$1" in
  image) [ -e "$F/images/${3//[\/:]/_}" ]; exit $? ;;
  build)
    echo "$*" > "$F/build.args"
    tgt=""; prev=""
    for a in "$@"; do [ "$prev" = "-t" ] && tgt="$a"; prev="$a"; done
    if [ -e "$F/slow" ]; then
      for i in $(seq 1 100); do echo "#1 [1/2] still working $i"; sleep 0.2; done
      exit 0
    fi
    echo "#1 [1/2] FROM base"; echo "#2 [2/2] RUN sdkmanager"
    if [ -e "$F/failsdk" ]; then echo "[build] ERROR: sdk-install: Android platform 31 was not installed (sdkmanager failed)"; echo "dial tcp: lookup dl.google.com: no such host"; exit 1; fi
    if [ -e "$F/fail" ]; then echo "dial tcp: lookup dl.google.com: no such host"; exit 1; fi
    : > "$F/images/${tgt//[\/:]/_}"; exit 0 ;;
esac
exit 0
FAKEDOCKER
chmod +x "$FAKE/bin/docker"
# An Android project in a git repo: the scan-stream preflight reads it as source.
ANDREPO="$WORK/android-repo"
mkdir -p "$ANDREPO/app/src/main"
printf 'plugins { id("com.android.application") }\nandroid { compileSdk = 35 }\n' > "$ANDREPO/app/build.gradle.kts"
cp "$ANDREPO/app/build.gradle.kts" "$ANDREPO/build.gradle.kts"
echo "rootProject.name = \"demo\"" > "$ANDREPO/settings.gradle.kts"
git init -q "$ANDREPO" && git -C "$ANDREPO" add -A && git -C "$ANDREPO" -c user.email=t@t -c user.name=t commit -q -m android

PATH="$FAKE/bin:$PATH" SBOM_OUTPUT_DIR="$WORK/android-out" UI_PORT="$AND_PORT" SBOM_DOCKER_SOCK="$WORK/fake.sock" \
    BOMLENS_ANDROID_BUILD_DIR="$WORK/android-recipe" BOMLENS_STATE_DIR="$WORK/android-state" \
    python3 "$SERVER" > "$WORK/server-android.log" 2>&1 &
AND_PID=$!
disown "$AND_PID" 2>/dev/null || true
and_ready=0
for _ in $(seq 1 30); do
    if curl -fsS "$AND_BASE/capabilities" >/dev/null 2>&1; then and_ready=1; break; fi
    kill -0 "$AND_PID" 2>/dev/null || break
    sleep 0.3
done
if [ "$and_ready" != 1 ]; then
    fail "android-feature server did not start" "$(tail -5 "$WORK/server-android.log")"
else
    and_json() { python3 -c "import sys,json;d=json.load(sys.stdin);print($1)"; }
    and_sse() { # $1=url -> JSON array of events
        curl -sN -H "Sec-Fetch-Site: same-origin" "$1" | python3 -c '
import sys, json
events, ev, data = [], None, []
for line in sys.stdin:
    line = line.rstrip("\n")
    if line.startswith("event: "): ev = line[7:]
    elif line.startswith("data: "): data.append(line[6:])
    elif line == "" and ev is not None:
        events.append({"event": ev, "data": json.loads("\n".join(data)) if data else None}); ev, data = None, []
print(json.dumps(events))'
    }

    st=$(curl -fsS "$AND_BASE/android-sdk-status?api=34")
    [ "$(echo "$st" | and_json "d['present'],d['termsAccepted'],d['buildAvailable'],d['image'],d['termsUrl']")" = "False False True bomlens-android-sdk34:latest https://developer.android.com/studio/terms" ] \
        && pass "android-sdk-status: image absent, terms not accepted, build available, image name and terms URL reported" \
        || fail "android-sdk-status shape" "$st"
    [ "$(curl -fsS "$AND_BASE/capabilities" | and_json "d['androidSdkBuild']")" = "True" ] \
        && pass "capabilities reports androidSdkBuild when the recipe and Docker are reachable" || fail "capabilities androidSdkBuild"
    # The api level is a request value that ends up in an image name and a build argument.
    badok=1
    for bad in abc "../x" 5 100 "34;id" "3 4"; do
        c=$(curl -s -o /dev/null -w '%{http_code}' -G --data-urlencode "api=$bad" "$AND_BASE/android-sdk-status")
        [ "$c" = "400" ] || { badok=0; echo "        api=$bad -> $c"; }
    done
    [ "$badok" = 1 ] && pass "android-sdk-status rejects non-numeric and out-of-range api levels (400)" || fail "api level validation"

    # No consent on file: the build is refused before a stream or docker call exists.
    c=$(curl -s -H "Sec-Fetch-Site: same-origin" -o "$WORK/and-403" -w '%{http_code}' "$AND_BASE/android-sdk-build-stream?api=34")
    if [ "$c" = "403" ] && [ "$(and_json "d['code']" < "$WORK/and-403")" = "ANDROID_SDK_TERMS_REQUIRED" ] && [ ! -e "$FAKE/build.args" ]; then
        pass "build is refused (403 ANDROID_SDK_TERMS_REQUIRED) without accepted terms, and docker is never called"
    else
        fail "build without consent was not refused" "HTTP $c $(cat "$WORK/and-403")"
    fi

    # Scan preflight: Android source + no image -> structured error, consent still needed.
    ev=$(and_sse "$AND_BASE/scan-stream?project=andpre&version=1.0&source=git-url&target=file://$ANDREPO")
    if echo "$ev" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
e = [x for x in evs if x['event'] == 'error'][0]['data']
assert e['code'] == 'ANDROID_SDK_IMAGE_MISSING' and e['consentRequired'] is True, e
assert e['api'] == 35 and e['image'] == 'bomlens-android-sdk35:latest' and e['buildAvailable'] is True, e
d = [x for x in evs if x['event'] == 'done'][0]['data']
assert d['ok'] is False and d['code'] == 'ANDROID_SDK_IMAGE_MISSING' and 'errorCode' not in d, d
"; then
        pass "an Android source scan without the SDK image returns ANDROID_SDK_IMAGE_MISSING with consentRequired and the detected API level"
    else
        fail "scan preflight for a missing Android SDK image" "$ev"
    fi

    # Consent: the body must accept and name the terms that were shown.
    c1=$(curl -s -o /dev/null -w '%{http_code}' -X POST -d '{"accept":false,"termsUrl":"https://developer.android.com/studio/terms"}' "$AND_BASE/android-sdk-consent")
    c2=$(curl -s -o /dev/null -w '%{http_code}' -X POST -d '{"accept":true,"termsUrl":"https://example.com/other"}' "$AND_BASE/android-sdk-consent")
    c3=$(curl -s -o /dev/null -w '%{http_code}' -X POST -d 'not json' "$AND_BASE/android-sdk-consent")
    c4=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Origin: http://evil.example" -d '{"accept":true,"termsUrl":"https://developer.android.com/studio/terms"}' "$AND_BASE/android-sdk-consent")
    if [ "$c1$c2$c3$c4" = "400400400403" ] && [ ! -e "$WORK/android-state/android-sdk-terms.json" ]; then
        pass "consent is refused for accept:false, a different terms URL, a bad body and a cross-site Origin; nothing is recorded"
    else
        fail "consent validation" "$c1 $c2 $c3 $c4"
    fi
    c=$(curl -s -o /dev/null -w '%{http_code}' -H "Origin: http://evil.example" "$AND_BASE/android-sdk-build-stream?api=34")
    [ "$c" = "403" ] && pass "a cross-site Origin on the build stream is rejected" || fail "build stream Origin check" "HTTP $c"
    # A no-cors cross-site GET (<img src=...>) carries no Origin; Sec-Fetch-Site names it.
    c1=$(curl -s -o /dev/null -w '%{http_code}' "$AND_BASE/android-sdk-build-stream?api=34")
    c2=$(curl -s -o /dev/null -w '%{http_code}' -H "Sec-Fetch-Site: cross-site" "$AND_BASE/android-sdk-build-stream?api=34")
    c3=$(curl -s -o /dev/null -w '%{http_code}' -H "Sec-Fetch-Site: same-site" "$AND_BASE/android-sdk-build-stream?api=34")
    c4=$(curl -s -o /dev/null -w '%{http_code}' -H "Sec-Fetch-Site: cross-site" -H "Origin: http://127.0.0.1:${AND_PORT}" "$AND_BASE/android-sdk-build-stream?api=34")
    if [ "$c1$c2$c3$c4" = "403403403403" ]; then
        pass "the build stream refuses a request with neither Origin nor Sec-Fetch-Site, and any Sec-Fetch-Site other than same-origin or none"
    else
        fail "build stream Sec-Fetch-Site rule" "$c1 $c2 $c3 $c4"
    fi
    c5=$(curl -s -o /dev/null -w '%{http_code}' -H "Sec-Fetch-Site: cross-site" "$AND_BASE/scan-stream?project=x&version=1&source=git-url&target=file:///nonexistent")
    c6=$(curl -s -o /dev/null -w '%{http_code}' -H "Sec-Fetch-Site: cross-site" "$AND_BASE/pull-stream?image=x")
    [ "$c5$c6" = "403403" ] && pass "scan-stream and pull-stream refuse a cross-site Sec-Fetch-Site (a request without the header is still served)" \
        || fail "scan/pull-stream Sec-Fetch-Site" "$c5 $c6"

    r=$(curl -s -X POST -d '{"accept":true,"termsUrl":"https://developer.android.com/studio/terms"}' "$AND_BASE/android-sdk-consent")
    if [ "$(echo "$r" | and_json "d['termsAccepted']")" = "True" ] \
        && python3 -c "import json;d=json.load(open('$WORK/android-state/android-sdk-terms.json'));assert d['accepted'] is True and d['acceptedAt']" \
        && [ "$(curl -fsS "$AND_BASE/android-sdk-status?api=34" | and_json "d['termsAccepted']")" = "True" ]; then
        pass "accepting the terms is recorded in the state directory and status then reports it"
    else
        fail "consent recording" "$r"
    fi
    ev=$(and_sse "$AND_BASE/scan-stream?project=andpre2&version=1.0&source=git-url&target=file://$ANDREPO")
    [ "$(echo "$ev" | python3 -c "import sys,json;print([x for x in json.load(sys.stdin) if x['event']=='error'][0]['data']['consentRequired'])")" = "False" ] \
        && pass "after consent the preflight error reports consentRequired:false (build can start)" || fail "consentRequired after consent" "$ev"

    # Build: progress, done ok, the docker arguments, and the status afterwards.
    ev=$(and_sse "$AND_BASE/android-sdk-build-stream?api=34")
    if echo "$ev" | python3 -c "
import sys, json
evs = json.load(sys.stdin)
assert any(e['event'] == 'progress' and e['data'] == {'phase': 'build', 'step': 1, 'steps': 2} for e in evs), evs
d = [e for e in evs if e['event'] == 'done'][0]['data']
assert d['ok'] is True and d['api'] == 34 and d['image'] == 'bomlens-android-sdk34:latest', d
" && grep -q -- "--build-arg ANDROID_API=34" "$FAKE/build.args" \
   && grep -q -- "-t bomlens-android-sdk34:latest .*android-recipe" "$FAKE/build.args"; then
        pass "the build stream emits progress and done ok, and builds with ANDROID_API, the image tag and the injected recipe directory"
    else
        fail "build stream" "$ev $(cat "$FAKE/build.args" 2>/dev/null)"
    fi
    [ "$(curl -fsS "$AND_BASE/android-sdk-status?api=34" | and_json "d['present']")" = "True" ] \
        && pass "status reports the image present after the build" || fail "status after build"
    ev=$(and_sse "$AND_BASE/android-sdk-build-stream?api=34")
    [ "$(echo "$ev" | python3 -c "import sys,json;d=[e for e in json.load(sys.stdin) if e['event']=='done'][0]['data'];print(d['ok'],d.get('alreadyPresent'))")" = "True True" ] \
        && pass "building an image that already exists answers alreadyPresent without rebuilding" || fail "alreadyPresent" "$ev"

    # Failure: the reason is classified.
    : > "$FAKE/fail"
    ev=$(and_sse "$AND_BASE/android-sdk-build-stream?api=33")
    [ "$(echo "$ev" | python3 -c "import sys,json;d=[e for e in json.load(sys.stdin) if e['event']=='done'][0]['data'];print(d['ok'],d['reason'])")" = "False dns" ] \
        && pass "a failed build reports done ok:false with a classified reason" || fail "build failure reason" "$ev"
    rm -f "$FAKE/fail"
    # The Dockerfile's own SDK-install failure message is told apart from network failures.
    : > "$FAKE/failsdk"
    ev=$(and_sse "$AND_BASE/android-sdk-build-stream?api=31")
    [ "$(echo "$ev" | python3 -c "import sys,json;d=[e for e in json.load(sys.stdin) if e['event']=='done'][0]['data'];print(d['ok'],d['reason'])")" = "False sdk-install" ] \
        && pass "an SDK install failure in the build is reported as reason sdk-install" || fail "sdk-install reason" "$ev"
    rm -f "$FAKE/failsdk"

    # Cancel: POST cancel stops a running build and the stream ends with reason cancelled.
    : > "$FAKE/slow"; rm -f "$FAKE/build.args"
    and_sse "$AND_BASE/android-sdk-build-stream?api=32" > "$WORK/and-cancel.json" &
    CAN_PID=$!
    for _ in $(seq 1 30); do [ -e "$FAKE/build.args" ] && break; sleep 0.2; done
    # One build at a time on the whole server: another API level is busy, not a second build.
    ev=$(and_sse "$AND_BASE/android-sdk-build-stream?api=30")
    [ "$(echo "$ev" | python3 -c "import sys,json;d=[e for e in json.load(sys.stdin) if e['event']=='done'][0]['data'];print(d['ok'],d['reason'])")" = "False busy" ] \
        && pass "a build for another API level while one runs is refused as busy (one build server-wide)" || fail "global build limit" "$ev"
    cr=$(curl -s -X POST "$AND_BASE/android-sdk-build-cancel?api=32")
    wait "$CAN_PID" 2>/dev/null
    rm -f "$FAKE/slow"
    if [ "$(echo "$cr" | and_json "d['cancelling']")" = "True" ] \
        && [ "$(python3 -c "import json;d=[e for e in json.load(open('$WORK/and-cancel.json')) if e['event']=='done'][0]['data'];print(d['ok'],d['reason'])")" = "False cancelled" ]; then
        pass "cancel stops a running build; the stream ends with reason cancelled"
    else
        fail "build cancel" "$cr $(cat "$WORK/and-cancel.json" 2>/dev/null)"
    fi
    [ "$(curl -s -X POST "$AND_BASE/android-sdk-build-cancel?api=32" | and_json "d['cancelling']")" = "False" ] \
        && pass "cancel with no build running reports cancelling:false" || fail "idle cancel"
fi
kill "$AND_PID" 2>/dev/null

# The recipe directory is this server's own setting: a relative or Dockerfile-less value gives no build.
build_dir=$(cd "$WORK" && SBOM_OUTPUT_DIR="$WORK/android-out" BOMLENS_ANDROID_BUILD_DIR="android-recipe" python3 -I -c "
import sys; sys.path.insert(0, '$ROOT_DIR/docker/web')
import server; print(repr(server.android_build_dir()))" 2>&1)
build_dir2=$(SBOM_OUTPUT_DIR="$WORK/android-out" BOMLENS_ANDROID_BUILD_DIR="$WORK/nowhere" python3 -I -c "
import sys; sys.path.insert(0, '$ROOT_DIR/docker/web')
import server; print(repr(server.android_build_dir()))" 2>&1)
[ "$build_dir $build_dir2" = "'' ''" ] && pass "a relative or Dockerfile-less BOMLENS_ANDROID_BUILD_DIR is not used as a build context" \
    || fail "android build dir validation" "$build_dir $build_dir2"
# build_android_image refuses on its own, whatever the caller did.
nb=$(SBOM_OUTPUT_DIR="$WORK/android-out" BOMLENS_STATE_DIR="$WORK/android-state" python3 -I -c "
import sys; sys.path.insert(0, '$ROOT_DIR/docker/web')
import server; print(server.build_android_image(34, lambda l: None))" 2>&1)
[ "$nb" = "(False, 'no-build-files', '')" ] && pass "build_android_image refuses when no recipe directory is injected" || fail "no-build-files" "$nb"
nc=$(SBOM_OUTPUT_DIR="$WORK/android-out" BOMLENS_STATE_DIR="$WORK/none" BOMLENS_ANDROID_BUILD_DIR="$WORK/android-recipe" python3 -I -c "
import sys; sys.path.insert(0, '$ROOT_DIR/docker/web')
import server; print(server.build_android_image(34, lambda l: None))" 2>&1)
[ "$nc" = "(False, 'no-consent', '')" ] && pass "build_android_image refuses without recorded consent" || fail "no-consent" "$nc"
# The host path of the launcher's recipe only feeds the command shown to the
# user. bomlens.sh --ui passes it; a relative path or one with a control
# character is dropped, and the status answer and the scan error both carry it.
if SBOM_OUTPUT_DIR="$WORK/android-out" python3 -I - "$ROOT_DIR" <<'AHPY'
import os, sys
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
def host(v):
    os.environ["BOMLENS_ANDROID_HOST_BUILD_DIR"] = v
    return server.android_host_build_dir()
assert host("/Users/me/bomlens/docker/android") == "/Users/me/bomlens/docker/android"
assert host("C:\\bomlens\\docker\\android") == "C:\\bomlens\\docker\\android"
assert host("/c/Users/me/bomlens/docker/android") == "/c/Users/me/bomlens/docker/android"
for bad in ("", "docker/android", "/a\nb", "/a\x1bb", "/" + "a" * 1100):
    assert host(bad) == "", repr(bad)
host("/r/docker/android")
assert server.android_status(34)["hostBuildDir"] == "/r/docker/android"
src = open(server.__file__).read()
assert '"hostBuildDir": android_host_build_dir(),\n    }' in src and src.count('sse("error", json.dumps(_answer))') == 2
print("ok")
AHPY
then
    pass "the recipe's host path is validated and reported for the manual build command"
else
    fail "BOMLENS_ANDROID_HOST_BUILD_DIR is not validated or not reported"
fi
if grep -q 'BOMLENS_ANDROID_HOST_BUILD_DIR=$REPO_DIR/docker/android' "$ROOT_DIR/scripts/bomlens.sh" \
   && grep -q '"${UI_ANDROID_FLAGS\[@\]}"' "$ROOT_DIR/scripts/bomlens.sh"; then
    pass "bomlens.sh --ui passes the checkout's docker/android host path to the UI"
else
    fail "bomlens.sh --ui does not pass BOMLENS_ANDROID_HOST_BUILD_DIR"
fi

echo ""
echo "== completeness_summary carries the engine's grade and sentences =="
# The engine writes <prefix>_completeness.json; the server only passes it through
# (done event, /scan detail, Recent list grade) and never judges again. An absent,
# foreign-schema or malformed file gives None so the UI keeps its old display.
CMP_OUT="$WORK/cmp-out"; mkdir -p "$CMP_OUT"
for g in complete partial unreliable; do
    mkdir -p "$CMP_OUT/cmp-$g"
    cp "$ROOT_DIR/tests/fixtures/good-cyclonedx.json" "$CMP_OUT/cmp-$g/cmp-${g}_bom.json"
    cp "$ROOT_DIR/tests/fixtures/completeness/$g.json" "$CMP_OUT/cmp-$g/cmp-${g}_completeness.json"
done
mkdir -p "$CMP_OUT/cmp-none" "$CMP_OUT/cmp-bad" "$CMP_OUT/cmp-long"
cp "$ROOT_DIR/tests/fixtures/good-cyclonedx.json" "$CMP_OUT/cmp-none/cmp-none_bom.json"
cp "$ROOT_DIR/tests/fixtures/good-cyclonedx.json" "$CMP_OUT/cmp-bad/cmp-bad_bom.json"
cp "$ROOT_DIR/tests/fixtures/good-cyclonedx.json" "$CMP_OUT/cmp-long/cmp-long_bom.json"
echo '{"schemaVersion": 2, "grade": "partial", "reasons": []}' > "$CMP_OUT/cmp-bad/cmp-bad_completeness.json"
if SBOM_OUTPUT_DIR="$CMP_OUT" python3 -I - "$ROOT_DIR" "$CMP_OUT" <<'PY'
import sys, os, json
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
out = sys.argv[2]
for g, code in (("complete", None), ("partial", "lockfile-missing"), ("unreliable", "empty-with-manifests")):
    fixture = json.load(open(os.path.join(sys.argv[1], "tests/fixtures/completeness", g + ".json")))
    c = server.completeness_summary("cmp-" + g)
    assert c["grade"] == g and c["gradeLabel"] == fixture["gradeLabel"], (g, c)
    assert [r["code"] for r in c["reasons"]] == ([code] if code else []), (g, c["reasons"])
    # The sentences are the engine's, word for word, in both languages.
    for got, want in zip(c["reasons"], fixture["reasons"]):
        assert got["message"] == want["message"] and got["fix"] == want["fix"], (g, got)
    assert server.scan_detail("cmp-" + g)["completeness"] == c, g
    row = next(r for r in server.list_scans() if r["id"] == "cmp-" + g)
    assert row["completeness"] == g, row
assert server.completeness_summary("cmp-none") is None
assert server.scan_detail("cmp-none")["completeness"] is None
assert next(r for r in server.list_scans() if r["id"] == "cmp-none")["completeness"] is None
assert server.completeness_summary("cmp-bad") is None, "another schemaVersion is not read"
# Hostile text is cut and flattened; an unknown grade drops the whole file.
json.dump({"schemaVersion": 1, "grade": "partial", "gradeLabel": {"en": "P"}, "componentCount": 3,
           "reasons": [{"code": "x", "grade": "weird", "detail": "a\nb" * 200,
                        "message": {"en": "m" * 5000, "ko": "k\x07"}, "fix": "not-a-dict"}] + [{}] * 40 + ["junk"]},
          open(os.path.join(out, "cmp-long", "cmp-long_completeness.json"), "w"))
c = server.completeness_summary("cmp-long")
assert len(c["reasons"]) == server.MAX_COMPLETENESS_REASONS, len(c["reasons"])
r = c["reasons"][0]
assert r["grade"] == "partial" and len(r["detail"]) == 200 and "\n" not in r["detail"], r
assert len(r["message"]["en"]) == server.MAX_COMPLETENESS_TEXT and r["message"]["ko"] == "k ", r
assert r["fix"] == {"en": "", "ko": ""}, r
json.dump({"schemaVersion": 1, "grade": "great", "reasons": []},
          open(os.path.join(out, "cmp-long", "cmp-long_completeness.json"), "w"))
assert server.completeness_summary("cmp-long") is None
PY
then
    pass "completeness_summary passes the three grades through done, /scan and the list, and rejects bad files"
else
    fail "completeness_summary contract"
fi

echo "== cancel cleanup: labelled containers, silent commands, folder discard =="
# remove_labeled_containers asks docker for containers carrying this UI
# container's owner label (and the run label) and removes exactly those ids; a
# silent command is stopped by the watcher; a cancelled run's folder goes but
# files an earlier scan left stay.
FAKEDOCKER3="$WORK/fakedockerbin3"; mkdir -p "$FAKEDOCKER3"
FAKE_DOCKER_LOG3="$WORK/fakedocker3.log"; : > "$FAKE_DOCKER_LOG3"
cat > "$FAKEDOCKER3/docker" <<'STUB'
#!/usr/bin/env bash
echo "docker $*" >> "$FAKE_DOCKER_LOG3"
case "${1:-}" in
  ps)
    # FAKE_PS_TABLE: lines "<id> <bomlens.run> <bomlens.scan>", filtered by
    # the label filters asked for. FAKE_PS_SEQ: one line of it per call (an
    # id, or empty for none).
    if [ -n "${FAKE_PS_TABLE:-}" ]; then
        _run=""; _scan=""
        for _a in "$@"; do
            case "$_a" in label=bomlens.run=*) _run="${_a#label=bomlens.run=}" ;;
                          label=bomlens.scan=*) _scan="${_a#label=bomlens.scan=}" ;; esac
        done
        while read -r _id _r _s; do
            [ -z "$_run" ] || [ "$_r" = "$_run" ] || continue
            [ -z "$_scan" ] || [ "$_s" = "$_scan" ] || continue
            echo "$_id"
        done < "$FAKE_PS_TABLE"
    elif [ -n "${FAKE_PS_SEQ:-}" ]; then
        _l="$(head -n 1 "$FAKE_PS_SEQ")"; sed -i 1d "$FAKE_PS_SEQ"; [ -z "$_l" ] || echo "$_l"
    else
        [ -n "${FAKE_PS_EMPTY:-}" ] || { echo abc123def456; echo 0123456789ab; }
    fi ;;
  rm)
    if [ -n "${FAKE_PS_TABLE:-}" ]; then
        shift 2
        for _id in "$@"; do grep -v "^$_id " "$FAKE_PS_TABLE" > "$FAKE_PS_TABLE.new"; mv "$FAKE_PS_TABLE.new" "$FAKE_PS_TABLE"; done
    fi ;;
esac
exit 0
STUB
chmod +x "$FAKEDOCKER3/docker"
if SBOM_OUTPUT_DIR="$OUT" PATH="$FAKEDOCKER3:$PATH" FAKE_DOCKER_LOG3="$FAKE_DOCKER_LOG3" \
   python3 - "$ROOT_DIR" > "$WORK/cancel-cleanup.out" <<'PY'
import os, sys, time, tempfile, shutil
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server

log = lambda: open(os.environ["FAKE_DOCKER_LOG3"]).read()
owner = server.sibling_owner()
assert owner, "no owner label"
n = server.remove_labeled_containers("demo_1.0")
calls = log()
assert n == 2, n
assert "docker ps -aq --filter label=bomlens.owner=%s --filter label=bomlens.run=demo_1.0" % owner in calls, calls
assert "docker rm -f abc123def456 0123456789ab" in calls, calls
# a run id that is not a plain name never reaches docker
open(os.environ["FAKE_DOCKER_LOG3"], "w").close()
assert server.remove_labeled_containers("../x") == 0 and log() == ""

# After a cancel, a container the engine creates after the docker run client
# was stopped is removed when it turns up; the passes end once none has for
# the quiet time, and the limit bounds them.
seq = os.path.join(tempfile.mkdtemp(), "seq")
os.environ["FAKE_PS_SEQ"] = seq
open(seq, "w").write("\n1a7e00000001\n" + "\n" * 20)
now = [0.0]
tick = lambda sec: now.__setitem__(0, now[0] + sec)
SCAN_A, SCAN_B = "a" * 32, "b" * 32
server.remove_run_containers_after_cancel("demo_1.0", SCAN_A, quiet=3, limit=20, sleep=tick, clock=lambda: now[0])
assert "docker rm -f 1a7e00000001" in log() and now[0] == 4, (now, log())
assert "--filter label=bomlens.scan=%s" % SCAN_A in log(), log()
open(seq, "w").write("1a7e00000002\n" * 40)
now[0] = 0.0
server.remove_run_containers_after_cancel("demo_1.0", SCAN_A, quiet=3, limit=20, sleep=tick, clock=lambda: now[0])
assert now[0] == 20, now
del os.environ["FAKE_PS_SEQ"]
# A scan id that is not this server's shape never reaches docker.
open(os.environ["FAKE_DOCKER_LOG3"], "w").close()
for bad in (None, "", "A" * 32, "a" * 31, "a" * 32 + ";"):
    server.remove_run_containers_after_cancel("demo_1.0", bad, sleep=tick, clock=lambda: now[0])
    assert server.remove_labeled_containers("demo_1.0", scan_id=bad or "x") == 0
assert log() == "", log()
print("PASS-LINE: after a cancel the run's containers are removed as they turn up, until none has for the quiet time, at most the limit")
# A new scan of the same project and version started while the removal goes
# on gets the same run label but its own scan id: its container survives,
# and the cancelled scan's late one goes.
table = os.path.join(tempfile.mkdtemp(), "table")
open(table, "w").write("1a7e00000003 demo_1.0 %s\nbeef00000004 demo_1.0 %s\n" % (SCAN_A, SCAN_B))
os.environ["FAKE_PS_TABLE"] = table
now[0] = 0.0
server.remove_run_containers_after_cancel("demo_1.0", SCAN_A, quiet=3, limit=20, sleep=tick, clock=lambda: now[0])
assert open(table).read() == "beef00000004 demo_1.0 %s\n" % SCAN_B, open(table).read()
assert "beef00000004" not in log() and "docker rm -f 1a7e00000003" in log(), log()
del os.environ["FAKE_PS_TABLE"]
# The run id stays claimed until that removal ends, so a new scan of the
# same name cannot even start meanwhile: in the scan handler's cleanup the
# release comes after it, in a finally of its own.
src = open(server.__file__, encoding="utf-8").read()
retry = src.index("remove_run_containers_after_cancel(run_id, scan_id)")
finish = src.rindex("broadcast.finish(run_id)", 0, retry)
assert "_scan_active.discard(scan_claimed)" not in src[finish:retry], "released before the removal ends"
after = src[retry:retry + 400]
assert after.index("finally:") < after.index("_scan_active.discard(scan_claimed)"), after
print("PASS-LINE: a new scan of the same name is never removed by the removal after a cancel (own scan id, run id held until it ends)")
open(os.environ["FAKE_DOCKER_LOG3"], "w").close()

# silent command: cancel turns true after ~1.5 s, nothing is printed; the
# watcher stops it well before the command's own 30 s.
t0 = time.monotonic()
# "; true" keeps the shell from exec-ing sleep, as dash does not on every
# system: sleep is then a child holding the output pipe open.
rc = server._stream_cmd(["sh", "-c", "sleep 30; true"], lambda l: None,
                        cancel=lambda: time.monotonic() - t0 > 1.5,
                        container="silent-container")
assert time.monotonic() - t0 < 10, time.monotonic() - t0
assert "docker stop -t %d silent-container" % server.CANCEL_GRACE_SECONDS in log(), log()

# folder discard: new entries go, the earlier scan's file stays
d = tempfile.mkdtemp(prefix="cx_", dir=server.OUTPUT_DIR)
open(os.path.join(d, "old_bom.json"), "w").write("{}")
keep = server.folder_signature(d)
open(os.path.join(d, "new_bom.json"), "w").write("{}")
os.makedirs(os.path.join(d, "sub"))
server.discard_cancelled_run(d, keep)
assert os.listdir(d) == ["old_bom.json"], os.listdir(d)
os.remove(os.path.join(d, "old_bom.json"))
open(os.path.join(d, "x.json"), "w").write("{}")
server.discard_cancelled_run(d, {})
assert not os.path.exists(d)

# a re-scan of the same project and version that is cancelled: the earlier
# scan's files carry the same names, and the run rewrote them (the engine
# clears them at its start). The rewritten files and the .scanmeta.json go;
# a file the run never touched stays.
d = tempfile.mkdtemp(prefix="cx_", dir=server.OUTPUT_DIR)
for n in ("demo_1.0_bom.json", ".scanmeta.json", "untouched.txt"):
    open(os.path.join(d, n), "w").write("earlier")
before = server.folder_signature(d)
for n in ("demo_1.0_bom.json", ".scanmeta.json"):
    os.remove(os.path.join(d, n))
    open(os.path.join(d, n), "w").write("this run, cancelled")
    st = os.stat(os.path.join(d, n))
    os.utime(os.path.join(d, n), ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))
server.discard_cancelled_run(d, before)
assert sorted(os.listdir(d)) == ["untouched.txt"], os.listdir(d)
shutil.rmtree(d)

# the poll-based peer check: a socket pair with the far end closed reads as
# closed, an open one does not
import socket as _s
a, b = _s.socketpair()
assert server._peer_closed(a) is False
b.close()
assert server._peer_closed(a) is True
a.close()

# bidirectional controls and line separators in completeness text are blanked
import json as _j
cdir = tempfile.mkdtemp(prefix="cx_", dir=server.OUTPUT_DIR)
_ctext = "a\u202eb\u2028c\u0085d\u2066e"
_cf = os.path.join(cdir, "x_completeness.json")
open(_cf, "w").write(_j.dumps({"schemaVersion": 1, "grade": "partial", "gradeLabel": {"en": _ctext, "ko": ""},
                                "reasons": [{"code": "c", "grade": "partial", "detail": _ctext}]}))
_cs = server.completeness_summary(os.path.basename(cdir))
assert _cs and _cs["reasons"][0]["detail"] == "a b c d e", _cs
shutil.rmtree(cdir)
PY
then
    pass_lines "$WORK/cancel-cleanup.out"
    pass "cancel cleanup removes labelled containers, stops silent commands, discards only the run's files"
else
    pass_lines "$WORK/cancel-cleanup.out"
    fail "cancel cleanup contract"
fi

# entrypoint.sh stop_sibling: with no id read yet it falls back to the cidfile,
# then to the container name, and removes the container after stopping it.
echo "== entrypoint stop_sibling: id, cidfile or name, then rm -f =="
SS_FN="$WORK/stop_sibling.sh"
{
    echo 'BOMLENS_CANCEL_GRACE=7'
    sed -n '/^SIBLING_CID=""$/,/^}$/p' "$ROOT_DIR/docker/entrypoint.sh"
} > "$SS_FN"
ss_ok=1
for case_ in id cidfile name pull; do
    : > "$FAKE_DOCKER_LOG3"
    CIDF="$WORK/ss.cid"; rm -f "$CIDF"
    # The function is sourced from a file built above, and the SIBLING_* values
    # are read by stop_sibling inside it, not here.
    # shellcheck disable=SC1090,SC2034
    ( export PATH="$FAKEDOCKER3:$PATH" FAKE_DOCKER_LOG3
      source "$SS_FN"
      SIBLING_NAME="bomlens-sib-9"
      case "$case_" in
        id) SIBLING_CID="cid-from-wait" ;;
        cidfile) SIBLING_CIDF="$CIDF"; echo "cid-from-file" > "$CIDF" ;;
        name) SIBLING_CIDF="$CIDF" ;;
        pull)
          # Cancel while the image is still being pulled: no container, no
          # cidfile, only the docker run client, which must be ended.
          export FAKE_PS_EMPTY=1
          sleep 30 & echo $! > "$WORK/ss.pid"
          SIBLING_CIDF="$CIDF"; SIBLING_PIDF="$WORK/ss.pid" ;;
      esac
      stop_sibling )
    case "$case_" in
        id) want="cid-from-wait" ;;
        cidfile) want="cid-from-file" ;;
        name) want="abc123def456" ;;
        pull) want="none" ;;
    esac
    if [ "$case_" = pull ]; then
        # the client is gone and nothing was stopped or removed
        if kill -0 "$(cat "$WORK/ss.pid")" 2>/dev/null; then
            ss_ok=0; echo "pull: the docker run client is still running"; kill "$(cat "$WORK/ss.pid")" 2>/dev/null
        fi
        ! grep -q "docker stop\|docker rm" "$FAKE_DOCKER_LOG3" || { ss_ok=0; echo "pull: $(cat "$FAKE_DOCKER_LOG3")"; }
    else
        grep -q "docker stop -t 7 $want" "$FAKE_DOCKER_LOG3" && grep -q "docker rm -f $want" "$FAKE_DOCKER_LOG3" || { ss_ok=0; echo "$case_: $(cat "$FAKE_DOCKER_LOG3")"; }
    fi
done
if [ "$ss_ok" = 1 ]; then
    pass "stop_sibling stops and removes the sibling by id, cidfile or name, and ends a pull in progress"
else
    fail "stop_sibling fallback"
fi

echo ""
echo "== entrypoint SOURCE mode prints the CLI's iOS/Swift notes =="
# The CLI prints the UIKit note in bomlens.sh, so a web UI scan (which runs the
# entrypoint in SOURCE mode) never showed it. The entrypoint now prints the same
# two sentences in its SOURCE branch only: a CLI run reaches it in POSTPROCESS
# mode, so the CLI log does not get them twice.
EP="$ROOT_DIR/docker/entrypoint.sh"
CLI="$ROOT_DIR/scripts/bomlens.sh"
src_branch=$(awk '/^    SOURCE\)$/{on=1} /^    POSTPROCESS\)$/{on=0} on' "$EP")
cli_info=$(grep -o 'iOS/Swift: SPM (Package.resolved) and CocoaPods[^"]*' "$CLI" | head -n 1)
cli_warn=$(grep -o 'Dependencies that come from the Apple platform (UIKit[^"]*' "$CLI" | head -n 1)
pp_branch=$(awk '/^    POSTPROCESS\)$/{on=1} /^    ANALYZE\)$/{on=0} on' "$EP")
if [ -n "$cli_info" ] && [ -n "$cli_warn" ] \
   && printf '%s\n' "$src_branch" | grep -qF "[INFO] $cli_info" \
   && printf '%s\n' "$src_branch" | grep -qF "[WARN]   $cli_warn" \
   && printf '%s\n' "$src_branch" | grep -q '_src_lang="$(detect_lang "$SRC_ROOT")"' \
   && printf '%s\n' "$src_branch" | grep -q 'if \[ "$_src_lang" = "swift" \]' \
   && ! printf '%s\n' "$pp_branch" | grep -qF "UIKit" \
   && grep -q -- '-e MODE=POSTPROCESS' "$CLI"; then
    pass "a web UI Swift scan logs the same UIKit note as the CLI, and a CLI run does not log it twice"
else
    fail "the entrypoint's SOURCE branch does not print the CLI's iOS/Swift notes"
fi
# The note is keyed on the pipeline's own detection: an iOS example reads as swift.
sw_lang=$(bash -c '. "$1"; detect_lang "$2"' _ "$ROOT_DIR/docker/lib/source-detect.sh" "$ROOT_DIR/examples/swift" 2>/dev/null)
[ "$sw_lang" = "swift" ] && pass "examples/swift is detected as swift, the case the note is printed for" \
    || fail "examples/swift detected as '$sw_lang', not swift"

echo ""
echo "== entrypoint SOURCE mode prints the CLI's C/C++ and no-manifest notes =="
# The same move for the C/C++ note and the note for a folder with no package
# manifest: every line bomlens.sh prints for LANG_DET cpp or unknown is in the
# entrypoint's SOURCE branch, and none of them in its POSTPROCESS branch.
nt_missing=""
for nt_lang in cpp unknown; do
    nt_lines=$(awk -v l="$nt_lang" '$0 ~ "if \\[ \"\\$LANG_DET\" = \"" l "\" \\]; then" {on=1; next} on && /^        fi$/ {on=0} on' "$CLI" \
        | sed -n 's/^ *log_warn "\(.*\)"$/\1/p')
    [ -n "$nt_lines" ] || nt_missing="$nt_missing $nt_lang:no-cli-lines"
    printf '%s\n' "$src_branch" | grep -q "if \[ \"\$_src_lang\" = \"$nt_lang\" \]" || nt_missing="$nt_missing $nt_lang:no-branch"
    while IFS= read -r nt_l; do
        [ -n "$nt_l" ] || continue
        printf '%s\n' "$src_branch" | grep -qF "[WARN] $nt_l" || nt_missing="$nt_missing $nt_lang:'${nt_l:0:40}'"
        printf '%s\n' "$pp_branch" | grep -qF "$nt_l" && nt_missing="$nt_missing $nt_lang:in-postprocess"
    done <<< "$nt_lines"
done
[ -z "$nt_missing" ] \
    && pass "a web UI C/C++ or no-manifest scan logs the same notes as the CLI, and a CLI run does not log them twice" \
    || fail "the entrypoint's SOURCE branch does not print the CLI's C/C++ and no-manifest notes" "$nt_missing"
# Without a sibling container the folder is read by syft, so the no-manifest
# note does not name the all-in-one image there.
printf '%s\n' "$src_branch" | grep -qF '[WARN] No package manifest detected (results may be sparse).' \
    && pass "the no-manifest note has a form for a scan with no sibling container" \
    || fail "the no-manifest note names the all-in-one image where syft reads the folder"
nt_cpp=$(mktemp -d); : > "$nt_cpp/conanfile.txt"
nt_none=$(mktemp -d); echo notes > "$nt_none/README.txt"
nt_got=$(bash -c '. "$1"; detect_lang "$2"; detect_lang "$3"' _ "$ROOT_DIR/docker/lib/source-detect.sh" "$nt_cpp" "$nt_none" 2>/dev/null | tr '\n' ' ')
rm -rf "$nt_cpp" "$nt_none"
[ "$nt_got" = "cpp unknown " ] && pass "a conanfile.txt folder reads as cpp and a folder with no manifest as unknown, the cases the notes are printed for" \
    || fail "detect_lang gave '$nt_got' for the C/C++ and no-manifest folders"

# Scan-target path handling has its own No-Docker suite; run it here so the
# existing CI step for this file covers it.
echo ""
echo "== scan-target paths (tests/test-scan-target-paths.sh) =="
if st_out=$(bash "$ROOT_DIR/tests/test-scan-target-paths.sh" 2>&1); then
    pass "tests/test-scan-target-paths.sh passes ($(echo "$st_out" | grep -c '^  PASS:') checks)"
else
    fail "tests/test-scan-target-paths.sh failed" "$(echo "$st_out" | grep -E 'FAIL|ERROR' | head -5)"
fi

echo ""
echo "== a picked folder's path is shown in the host's own separator =="
if SBOM_UI_HOST_DIR='C:\\Users\\a\\out' python3 - "$SERVER" <<'DISPPY'
import importlib.util, os, sys, tempfile
spec = importlib.util.spec_from_file_location("server", sys.argv[1])
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)
root = tempfile.mkdtemp()
os.makedirs(os.path.join(root, "rust", "src"))
server.EXTRA_SCAN_ROOTS[:] = [{"path": root, "hostPath": "C:\\Users\\a\\r2"}]
assert server.display_path_of(root) == "C:\\Users\\a\\r2"
assert server.display_path_of(os.path.join(root, "rust")) == "C:\\Users\\a\\r2\\rust", server.display_path_of(os.path.join(root, "rust"))
assert server.display_path_of(os.path.join(root, "rust", "src")) == "C:\\Users\\a\\r2\\rust\\src"
server.EXTRA_SCAN_ROOTS[:] = [{"path": root, "hostPath": "/Users/a/r2"}]
assert server.display_path_of(os.path.join(root, "rust")) == "/Users/a/r2/rust"
DISPPY
then
    pass "display_path_of joins a sub-folder with backslashes under a Windows host path and slashes under a POSIX one"
else
    fail "display_path_of separators"
fi

# -- source match review: decisions upload and the review page (POST /match-decisions) --
MD="$OUT/md_1.0"; mkdir -p "$MD"
cat > "$MD/md_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[
 {"type":"library","name":"openssl","version":"3.0.0","bom-ref":"v1","properties":[{"name":"bomlens:identifiedBy","value":"scanoss"}]},
 {"type":"library","name":"lodash","version":"4.17.21","bom-ref":"n1"}],
 "dependencies":[{"ref":"n1","dependsOn":["v1"]},{"ref":"v1"}]}
JSON
echo '{"components":[]}' > "$MD/md_1.0_vendored.cdx.json"
echo '{"a.c":[{"id":"snippet","matched":"90%","lines":"1-60","component":"openssl","version":"3.0.0","purl":["pkg:github/openssl/openssl"],"source_hash":"abc","licenses":[{"name":"Apache-2.0"}]}]}' > "$MD/md_1.0_vendored_raw.json"
echo '<!DOCTYPE html><p>review</p>' > "$MD/md_1.0_vendored_review.html"
post_md() { curl -s -o "${2:-/dev/null}" -w '%{http_code}' -X POST -H "Content-Type: application/json" --data-binary "$1" "$BASE/match-decisions?id=${3:-md_1.0}"; }
[ "$(post_md '[]' /dev/null '../../etc')" = "400" ] && pass "/match-decisions blocks a traversal scan id (400)" || fail "traversal id on /match-decisions"
[ "$(post_md '{"a":1}')" = "400" ] && pass "/match-decisions refuses a document that is not a list (400)" || fail "non-list decisions"
[ "$(post_md '[{"component":"pkg:github/openssl/openssl","decision":"coincidence","files":5}]')" = "400" ] && pass "/match-decisions answers 400 for fields of the wrong type" || fail "malformed fields"
[ "$(post_md '[]' /dev/null nothing_1.0)" = "404" ] && pass "/match-decisions answers 404 for a scan with no match result" || fail "missing scan"
[ "$(post_md '[{"component":"pkg:github/other/x","decision":"coincidence"}]')" = "422" ] && [ ! -e "$MD/md_1.0_bom.reviewed.json" ] \
    && pass "decisions that apply to nothing write no file (422)" || fail "unrelated decisions"
curl -fsS "$BASE/scan?id=md_1.0" | python3 -c "
import sys, json
c = json.load(sys.stdin)['scanoss']['counts']
assert c == {'decide': 1, 'auto': 0, 'reference': 0, 'decided': 0, 'total': 1, 'recheck': 0, 'reasons': {'partial': 1}}, c
" 2>/dev/null \
    && pass "the scan reports how many source matches wait for a decision, and why" || fail "scanoss counts"
[ ! -e "$MD/md_1.0_match_counts.json" ] \
    && pass "a refused or unrelated decisions file keeps no counts" || fail "counts kept without an applied file"
code=$(post_md '[{"component":"pkg:github/openssl/openssl","decision":"coincidence"}]' "$WORK/md.json")
if [ "$code" = "200" ] && python3 - "$MD" "$WORK/md.json" <<'PY'
import json, os, sys
d, r = sys.argv[1], json.load(open(sys.argv[2]))
new = json.load(open(os.path.join(d, "md_1.0_bom.reviewed.json")))
assert r["file"] == "md_1.0_bom.reviewed.json" and r["leftOut"] == 1, r
assert [c["name"] for c in new["components"]] == ["lodash"], new
assert new["dependencies"] == [{"ref": "n1", "dependsOn": []}] and new["version"] == 2, new
assert len(json.load(open(os.path.join(d, "md_1.0_bom.json")))["components"]) == 2
assert any(f["name"] == r["file"] for f in r["results"]), r["results"]
assert not [n for n in os.listdir(d) if n.endswith((".in", ".tmp"))]
PY
then pass "decisions write a reviewed SBOM copy and leave the scan's SBOM as it was"
else fail "apply decisions" "$code $(cat "$WORK/md.json" 2>/dev/null)"; fi
hdr=$(curl -s -D - -o /dev/null "$BASE/file?id=md_1.0&name=md_1.0_vendored_review.html")
echo "$hdr" | grep -qi '^content-security-policy: sandbox allow-scripts' && ! echo "$hdr" | grep -qi 'allow-same-origin' \
    && echo "$hdr" | grep -qi "img-src data:; font-src data:" && ! echo "$hdr" | grep -qi "connect-src\|img-src [^;]*http" \
    && pass "the review page is served sandboxed, outside the app's origin" || fail "review page headers" "$hdr"
curl -fsS "$BASE/scan?id=md_1.0" | grep -q '"review": {"en": "md_1.0_vendored_review.html"}' \
    && pass "the scan detail names the review page" || fail "scan detail has no review page"
python3 - "$MD" "$WORK/md.json" <<'PY' \
    && pass "applying keeps the counts alone, with none of the decisions, and answers with them" || fail "kept counts"
import json, os, sys
kept = open(os.path.join(sys.argv[1], "md_1.0_match_counts.json")).read()
want = {"decide": 0, "auto": 0, "reference": 0, "decided": 1, "total": 1, "recheck": 0, "reasons": {}}
assert json.loads(kept) == want and json.load(open(sys.argv[2]))["counts"] == want, kept
PY
curl -fsS "$BASE/scan?id=md_1.0" | python3 -c "
import sys, json
c = json.load(sys.stdin)['scanoss']['counts']
assert c['decide'] == 0 and c['decided'] == 1 and c['total'] == 1, c
" 2>/dev/null \
    && pass "after a decisions file is applied the scan reports what is left" || fail "scanoss counts after apply"
{ curl -fsS "$BASE/results?id=md_1.0"; curl -fsS "$BASE/download-all?id=md_1.0" -o "$WORK/md.zip"; unzip -l "$WORK/md.zip"; } | grep -q '_match_counts' \
    && fail "the kept counts are listed or bundled" || pass "the kept counts are not listed or bundled"
# A match result newer than the kept counts is counted again. The saved
# decisions would otherwise be counted, so they go first.
rm -f "$MD/md_1.0_match_decisions.json"
sleep 1; touch "$MD/md_1.0_vendored_raw.json"
curl -fsS "$BASE/scan?id=md_1.0" | python3 -c "
import sys, json
c = json.load(sys.stdin)['scanoss']['counts']
assert c['decide'] == 1 and c['decided'] == 0, c
" 2>/dev/null \
    && pass "counts older than the match result are not used" || fail "stale counts used"
# A match result the review script cannot group still offers its review page.
cp "$MD/md_1.0_vendored_raw.json" "$WORK/raw.keep"
echo '{"a.c":[{"id":"snippet","component":"odd","purl":5}]}' > "$MD/md_1.0_vendored_raw.json"
curl -fsS "$BASE/scan?id=md_1.0" | python3 -c "
import sys, json
s = json.load(sys.stdin)['scanoss']
assert s['review'] == {'en': 'md_1.0_vendored_review.html'} and 'counts' not in s, s
" 2>/dev/null \
    && pass "when counting fails the counts are left out and the review page is still offered" || fail "scanoss counts failure"
echo '{"a.c":[{"id":"none"}]}' > "$MD/md_1.0_vendored_raw.json"
curl -fsS "$BASE/scan?id=md_1.0" | grep -q 'md_1.0_vendored_review' \
    && fail "a result with no match offers a review" || pass "a result with no match offers no review"
cp "$WORK/raw.keep" "$MD/md_1.0_vendored_raw.json"
curl -fsS "$BASE/results?id=md_1.0" | grep -q '_vendored_review\|_vendored_raw' \
    && fail "files that quote the sources are listed for download" || pass "the match result and pages are not listed for download"

# -- in-app source match review (GET and POST /match-review*) --
MR="$OUT/mr_1.0"; mkdir -p "$MR" "$WORK/mrsrc/src"
echo '{"components":[]}' > "$MR/mr_1.0_vendored.cdx.json"
cat > "$MR/mr_1.0_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[
 {"type":"library","name":"libbar","version":"3.0","bom-ref":"b","properties":[{"name":"bomlens:identifiedBy","value":"scanoss"}]},
 {"type":"library","name":"keep","bom-ref":"k"}]}
JSON
seq 1 80 | sed 's/^/bar line /' > "$WORK/mrsrc/src/c.c"
seq 1 40 | sed 's/^/foo line /' > "$WORK/mrsrc/src/a.c"
seq 1 40 | sed 's/^/two sources /' > "$WORK/mrsrc/src/m.c"
cat > "$MR/mr_1.0_vendored_raw.json" <<'JSON'
{"src/a.c":[{"id":"file","matched":"100%","lines":"all","component":"libfoo","version":"1","purl":["pkg:x/libfoo"],"licenses":[{"name":"MIT"}]}],
 "src/c.c":[{"id":"snippet","matched":"62%","lines":"10-60","component":"libbar","version":"3.0","purl":["pkg:x/libbar"],"licenses":[{"name":"GPL-2.0-only"}]}],
 "src/m.c":[{"id":"snippet","matched":"90%","lines":"1-30","component":"permis","version":"1","purl":["pkg:x/permis"],"licenses":[{"name":"MIT"}]},
            {"id":"snippet","matched":"85%","lines":"1-30","component":"strong","version":"2","purl":["pkg:x/strong"],"licenses":[{"name":"GPL-3.0-only"}]}]}
JSON
mr_data() {
    python3 "$ROOT_DIR/docker/lib/snippet-review.py" stamp "$MR/mr_1.0_vendored_raw.json" --root "$WORK/mrsrc" \
    && python3 "$ROOT_DIR/docker/lib/snippet-review.py" index "$MR/mr_1.0_vendored_raw.json" --root "$WORK/mrsrc" > "$MR/mr_1.0_vendored_review.json" \
    && python3 "$ROOT_DIR/docker/lib/snippet-review.py" texts "$MR/mr_1.0_vendored_raw.json" --root "$WORK/mrsrc" > "$MR/mr_1.0_vendored_texts.json"
}
mr_data || fail "could not write the review data"
mr_report() {  # reads "ok|name" and "no|name|detail" lines
    local state name detail
    while IFS='|' read -r state name detail; do
        case "$state" in
            ok) pass "$name" ;;
            no) fail "$name" "$detail" ;;
        esac
    done
}
cat > "$WORK/mr.py" <<'PY'
import json, os, sys, threading, urllib.error, urllib.parse, urllib.request
BASE, OUT = sys.argv[1], sys.argv[2]
MR = os.path.join(OUT, "mr_1.0")
STORE = os.path.join(MR, "mr_1.0_match_decisions.json")

def call(path, body=None, headers=None, rid="mr_1.0", raw=None, **query):
    url = "%s%s?%s" % (BASE, path, urllib.parse.urlencode(dict({"id": rid}, **query)))
    data = raw if raw is not None else (None if body is None else json.dumps(body).encode())
    post = path.split("/")[-1] in ("decisions", "import", "apply", "match-decisions") or data is not None
    req = urllib.request.Request(url, data=data if data is not None else (b"" if post else None),
                                 headers=headers or {}, method="POST" if post else "GET")
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read()), r.headers
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}"), e.headers

def check(name, cond, detail=""):
    print("ok|%s" % name if cond else "no|%s|%s" % (name, str(detail).replace("\n", " ")[:400]))

def item(doc, key):
    return next(i for i in doc["items"] if i["key"] == key)

R, D, I, A = "/match-review", "/match-review/decisions", "/match-review/import", "/match-review/apply"
if sys.argv[3] == "main":
    codes = [call(p, rid="../../etc")[0] for p in (R, R + "/text", D, I, A)]
    check("/match-review* refuses a traversal scan id (400)", codes == [400] * 5, codes)
    codes = [call(p, rid="nothing_1.0")[0] for p in (R, R + "/text", D, I, A)]
    check("/match-review* answers 404 for a scan with no review data", codes == [404] * 5, codes)
    codes = [call(p, headers={"Sec-Fetch-Site": "cross-site"})[0] for p in (R, R + "/text", D, I, A)]
    codes += [call(p, headers={"Origin": "http://evil.example"})[0] for p in (R, R + "/text", D, I, A)]
    check("/match-review* refuses another site and another origin (403)", codes == [403] * 10, codes)

    code, doc, hdr = call(R)
    check("GET /match-review returns the queue with states, counts and no file text",
          code == 200 and doc["version"] == 0 and doc["name"] == "mr_1.0" and doc["decisions"] == [] and doc["reviewed"] is None
          and doc["tabs"] == {"decide": 2, "recheck": 0, "decided": 0, "auto": 1, "reference": 0}
          and doc["counts"]["total"] == 2 and "src/a.c" in doc["tree"] and "bar line 1" not in json.dumps(doc)
          and hdr["X-Content-Type-Options"] == "nosniff", (code, doc))
    bar = item(doc, "pkg:x/libbar")
    key = bar["files"][0]["textKey"]
    code, got, hdr = call(R + "/text", key=key)
    check("GET /match-review/text returns the text of a key the queue names",
          code == 200 and got["text"].startswith("bar line 1\n") and hdr["Content-Type"] == "application/json"
          and hdr["X-Content-Type-Options"] == "nosniff", (code, got))
    codes = [call(R + "/text", key=k)[0] for k in ("0" * 24, "src/c.c", "../mr_1.0_bom.json", "/etc/passwd", "")]
    check("GET /match-review/text takes no path and no unknown key (404)", codes == [404] * 5, codes)

    ok = {"component": "pkg:x/libbar", "decision": "coincidence"}
    bad = [call(D, {"version": 0, "entry": e})[0] for e in (
        {"component": "pkg:x/libbar", "decision": "ours"},
        {"component": "pkg:x/libbar", "decision": "nope"},
        dict(ok, reason=5), dict(ok, reason="x" * 2001), dict(ok, files=[{"key": 1}]))]
    bad += [call(D, b)[0] for b in ({"entry": ok}, {"version": "0", "entry": ok}, {"version": 0}, [])]
    bad.append(call(D, raw=b"{nope")[0])
    check("POST /match-review/decisions refuses an incomplete, mistyped or overlong decision (400)", bad == [400] * 10, bad)
    code = call(D, raw=b"[", headers={"Content-Length": str(1024 * 1024 + 1)})[0]
    check("POST /match-review/decisions refuses a request over the size limit (413)", code == 413, code)
    codes = [call(D, {"version": 0, "entry": e})[0] for e in (
        {"component": "pkg:x/nothing", "decision": "coincidence"},
        dict(ok, files=[{"key": "other", "alt": ""}]))]
    check("a decision that matches no item as it is now is refused (422)", codes == [422, 422], codes)
    code, got, _ = call(D, {"version": 7, "entry": ok})
    check("a stale version is refused with the current one (409)", code == 409 and got["version"] == 0, (code, got))
    check("a refused decision saves nothing", not os.path.exists(STORE))

    code, got, _ = call(D, {"version": 0, "entry": dict(ok, reviewer="kim", extra="dropped")})
    v1 = got.get("version")
    entry = got.get("entry", {})
    check("a decision is saved with a time and the files it holds for",
          code == 200 and v1 and entry["at"].endswith("Z") and entry["files"][0]["key"] == bar["files"][0]["rkey"]
          and "extra" not in entry and got["item"]["state"] == "decided" and got["tabs"]["decided"] == 1
          and got["counts"]["decide"] == 1, (code, got))
    scan = call("/scan", rid="mr_1.0")[1]["scanoss"]
    check("the scan detail follows the saved decisions", scan["reviewData"] is True and scan["counts"]["decided"] == 1
          and scan["counts"]["decide"] == 1, scan)
    listed = [f["name"] for f in call("/results")[1]]
    import io, zipfile
    zipped = zipfile.ZipFile(io.BytesIO(urllib.request.urlopen(BASE + "/download-all?id=mr_1.0").read())).namelist()
    check("the review data and the saved decisions are neither listed nor bundled",
          "mr_1.0_bom.json" in zipped and not [n for n in listed + zipped
          if n.endswith(("_vendored_review.json", "_vendored_texts.json", "_match_decisions.json"))], (listed, zipped))

    contest = next(i for i in call(R)[1]["items"] if i["kind"] == "contest")
    code = call(D, {"version": v1, "entry": {"contest": contest["key"], "decision": "origin", "choice": "pkg:x/none", "reason": "r"}})[0]
    check("an origin that is not a candidate is refused (422)", code == 422, code)
    code, got, _ = call(D, {"version": v1, "entry": {"contest": contest["key"], "decision": "origin", "choice": "pkg:x/permis", "reason": "header"}})
    e = got.get("entry", {})
    check("choosing the origin of a contest fills in the rest of the decision",
          code == 200 and e["component"] == "pkg:x/permis" and e["version"] == "1" and e["needs_sample"] is True
          and [o["purl"] for o in e["others"]] == ["pkg:x/strong"] and got["tabs"]["decide"] == 0, (code, got))
    v2 = got["version"]
    code, got, _ = call(D, {"version": v2, "undo": True})
    check("undo takes back the last decision and returns the item",
          code == 200 and got["version"] == v1 and got["entry"]["decision"] == "origin" and got["item"]["state"] == "decide"
          and got["tabs"]["decided"] == 1, (code, got))
    code, got, _ = call(D, {"version": v1, "entry": {"contest": contest["key"], "decision": "later"}})
    check("a later mark is saved and the item still waits",
          code == 200 and got["item"]["state"] == "decide" and got["item"]["decision"]["decision"] == "later", (code, got))
    v3 = got["version"]

    code = call(A, {"version": v1})[0]
    check("apply refuses a stale version (409)", code == 409, code)
    code, got, _ = call(A)
    reviewed = json.load(open(os.path.join(MR, "mr_1.0_bom.reviewed.json"))) if code == 200 else {}
    check("apply writes the reviewed SBOM from the saved decisions",
          code == 200 and got["file"] == "mr_1.0_bom.reviewed.json" and got["leftOut"] == 1 and got["version"] == v3
          and [c["name"] for c in reviewed["components"]][0] == "keep" and "libbar" not in [c["name"] for c in reviewed["components"]]
          and got["reviewed"] == {"file": got["file"], "stale": False}
          and any(f["name"] == got["file"] for f in got["results"])
          and not [n for n in os.listdir(MR) if n.endswith(".tmp")], (code, got, reviewed))
    check("apply leaves the scan's SBOM as it was", len(json.load(open(os.path.join(MR, "mr_1.0_bom.json")))["components"]) == 2)
    got = call(R, summary="1")[1]
    check("summary=1 answers with the numbers only",
          got["tabs"]["decided"] == 1 and got["version"] == v3 and got["reviewed"]["stale"] is False
          and not {"items", "tree", "originTrees", "decisions"} & set(got), got)
    got = call(D, {"version": v3, "undo": True})[1]
    check("a decision after apply marks the reviewed SBOM as older", got["reviewed"]["stale"] is True, got)
    got = call(D, {"version": got["version"], "undo": True})[1]
    check("undoing every decision leaves version 0", got["version"] == 0 and got["tabs"]["decided"] == 0, got)
    code = call(D, {"version": 0, "undo": True})[0]
    check("undo with nothing saved is refused (400)", code == 400, code)
    code = call(A)[0]
    check("apply with no saved decision is refused (422)", code == 422, code)

    codes = [call(I, b)[0] for b in ({"a": 1}, [dict(ok, files=5)])] + [call(I, raw=b"{nope")[0]]
    check("import refuses what is not a decisions file (400)", codes == [400] * 3, codes)
    code = call(I, raw=b"[", headers={"Content-Length": str(8 * 1024 * 1024 + 1)})[0]
    check("import refuses a file over the size limit (413)", code == 413, code)
    code = call(I, [{"component": "pkg:x/none", "decision": "coincidence"}])[0]
    check("import refuses a file that names no item of this scan (422)", code == 422, code)
    upload = [ok, {"component": "pkg:x/none", "decision": "coincidence"}, {"component": "pkg:x/libbar", "decision": "ours"}]
    code, got, _ = call(I, upload)
    again = call(I, upload)[1]
    check("import adds the complete decisions once",
          code == 200 and got["added"] == 2 and got["skipped"] == 1 and got["counts"]["decided"] == 1
          and again["added"] == 0 and again["version"] == got["version"], (code, got, again))

    keep = open(STORE, "rb").read()
    open(STORE, "w").write("{damaged")
    codes = [call(R)[0], call(D, {"version": 0, "entry": ok})[0], call(I, [ok])[0], call(A)[0]]
    check("a damaged decisions file is reported and not overwritten",
          codes == [500] * 4 and open(STORE).read() == "{damaged", codes)
    open(STORE, "wb").write(keep)

    # /match-decisions keeps working, and what it applies is saved too
    os.remove(STORE)
    code, got, _ = call("/match-decisions", [{"contest": contest["key"], "decision": "coincidence"}])
    doc = call(R)[1]
    check("a file applied through /match-decisions shows up in the review",
          code == 200 and doc["tabs"]["decided"] == 1 and doc["reviewed"]["stale"] is False, (code, got, doc))
    call(D, {"version": doc["version"], "undo": True})
    os.remove(STORE)
    twice = {"contest": contest["key"], "decision": "coincidence"}
    code = call("/match-decisions", [twice, twice])[0]
    doc = call(R)[1]
    check("an entry repeated in the applied file does not mark the reviewed SBOM as older",
          code == 200 and len(doc["decisions"]) == 1 and doc["reviewed"]["stale"] is False, (code, doc))
    call(D, {"version": doc["version"], "undo": True})
    call(D, {"version": 0, "entry": ok})
elif sys.argv[3] == "changed":
    code, doc, _ = call(R)
    bar = item(doc, "pkg:x/libbar")
    check("a decision whose files changed is shown for another look, with what changed",
          code == 200 and bar["state"] == "recheck" and bar["decision"] is None
          and bar["previous"]["decision"]["decision"] == "coincidence" and bar["previous"]["newFiles"] == ["src/d.c"]
          and bar["previous"]["missingFiles"] == 0 and doc["tabs"]["recheck"] == 1 and doc["counts"]["recheck"] == 1, (code, bar))
    scan = call("/scan", rid="mr_1.0")[1]["scanoss"]
    check("the scan detail counts it as waiting again", scan["counts"]["recheck"] == 1 and scan["counts"]["decided"] == 0, scan)
    got = call(D, {"version": doc["version"], "entry": {"component": "pkg:x/libbar", "decision": "later"}})[1]
    check("a later mark does not hide that an item needs another look",
          got["item"]["state"] == "recheck" and got["item"]["decision"]["decision"] == "later"
          and got["item"]["previous"]["decision"]["decision"] == "coincidence" and got["counts"]["recheck"] == 1, got)
elif sys.argv[3] == "private":
    base = BASE + "/file?id=mr_1.0&name="
    def status(name):
        try:
            with urllib.request.urlopen(base + urllib.parse.quote(name)) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code
    names = ["mr_1.0_vendored_review.json", "mr_1.0_vendored_texts.json", "mr_1.0_match_decisions.json"]
    codes = [status(n) for n in names + [n.upper() for n in names]]
    check("GET /file serves neither the review data nor the saved decisions (404)",
          codes == [404] * 6 and status("mr_1.0_bom.json") == 200, codes)

    with open(STORE, "w") as fh:
        json.dump([], fh)
    entry = {"component": "pkg:x/libbar", "decision": "coincidence",
             "files": [], "others": [{"purl": "p", "junk": "dropped"}]}
    results = []
    def post():
        results.append(call(D, {"version": 0, "entry": entry})[:2])
    def read():
        key = item(call(R)[1], "pkg:x/libbar")["files"][0]["textKey"]
        results.append(("read", call(R + "/text", key=key)[0]))
    threads = [threading.Thread(target=f) for f in [post] * 12 + [read] * 6]
    [t.start() for t in threads]
    [t.join() for t in threads]
    posts = sorted(code for code, _ in results if code != "read")
    check("of concurrent decisions on one version exactly one is saved",
          posts == [200] + [409] * 11 and [c for k, c in results if k == "read"] == [200] * 6
          and len(json.load(open(STORE))) == 1, (posts, results[-3:]))
    saved = json.load(open(STORE))[0]
    check("unknown fields inside files and others are not saved", saved["others"] == [{"purl": "p"}]
          and sorted(saved["files"][0]) == ["alt", "key"], saved)

    # a saved list just under the limit: one more decision does not fit
    limit = 8 * 1024 * 1024
    filler = {"component": "pkg:x/filler", "decision": "coincidence", "reason": "x" * 1900}
    n = limit // len(json.dumps(filler) + ", ") - 1
    body = json.dumps([filler] * n)
    body = body[:-1] + " " * (limit - 100 - len(body)) + "]"
    open(STORE, "w").write(body)
    version = call(R)[1]["version"]
    full = [call(D, {"version": version, "entry": {"component": "pkg:x/libbar", "decision": "coincidence"}})[0],
            call(I, [{"component": "pkg:x/libbar", "decision": "coincidence", "reason": "r"}])[0]]
    check("a full decisions file refuses more (413) and stays as it was",
          full == [413, 413] and open(STORE).read() == body, full)
    os.remove(STORE)
elif sys.argv[3] == "shared":
    kw = {"rid": "sk_1.0"}
    store = os.path.join(OUT, "sk_1.0", "sk_1.0_match_decisions.json")
    doc = call(R, **kw)[1]
    a, b = sorted(doc["items"], key=lambda i: i["name_key"])
    check("two groups of one purl keep their own id", a["key"] == b["key"] == "pkg:x/ssl" and a["id"] != b["id"], doc)
    def pins(i):
        return [{"key": f["rkey"], "alt": f["akey"]} for f in i["files"]]
    ea = {"component": "pkg:x/ssl", "decision": "coincidence", "files": pins(a)}
    eb = {"component": "pkg:x/ssl", "decision": "coincidence", "files": pins(b)}
    first = call(D, {"version": 0, "entry": eb}, **kw)[1]
    states = {i["id"]: i["state"] for i in first["items"]}
    check("a decision pinned to one of them leaves the other waiting, not up for another look",
          first["item"]["id"] == b["id"] and states == {a["id"]: "decide", b["id"]: "decided"}
          and first["tabs"]["recheck"] == 0, first)
    second = call(D, {"version": first["version"], "entry": ea}, **kw)[1]
    again = call(I, [eb, ea], **kw)[1]
    check("import does not take the other group's decision for a repeat or a change",
          again["added"] == 0 and again["version"] == second["version"] and again["tabs"]["decided"] == 2, again)
    undone = call(D, {"version": second["version"], "undo": True}, **kw)[1]
    check("undo returns the group the removed decision was about",
          undone["item"]["id"] == a["id"] and undone["item"]["state"] == "decide" and undone["tabs"]["decided"] == 1, undone)
    undone = call(D, {"version": undone["version"], "undo": True}, **kw)[1]
    check("and the other one after it", undone["item"]["id"] == b["id"] and undone["tabs"]["decided"] == 0, undone)
elif sys.argv[3] == "carry":
    C = "/match-review/carry"
    def store(rid):
        return os.path.join(OUT, rid, rid + "_match_decisions.json")
    def pins(i):
        return [{"key": f["rkey"], "alt": f["akey"]} for f in i["files"]]
    old = call(R, rid="cy_1.0")[1]
    libbar, contest = item(old, "pkg:x/libbar"), next(i for i in old["items"] if i["kind"] == "contest")
    libfoo = item(old, "pkg:x/libfoo")
    v = 0
    for e in ({"component": "pkg:x/libbar", "decision": "coincidence", "reviewer": "kim", "files": pins(libbar)},
              {"contest": contest["key"], "decision": "coincidence", "reviewer": "kim"},
              {"component": "pkg:x/libfoo", "decision": "ours", "reason": "ours", "reviewer": "kim"},
              {"component": "pkg:x/libfoo", "decision": "later"}):
        code, got, _ = call(D, {"version": v, "entry": e}, rid="cy_1.0")
        v = got.get("version")
        assert code == 200, (code, got)
    # the same project, a later scan, whose libbar has one more file: it needs another look
    code, got, _ = call(C, rid="cy_2.0")
    expect = {"id": "cy_1.0", "project": "carryproj", "version": "1.0"}
    check("GET carry finds the latest earlier scan of the same project and splits what still holds",
          code == 200 and got["from"] == expect and got["usable"] == 1 and got["needsRecheck"] == 1
          and got["alreadyDecided"] == 0, (code, got))
    check("a decision whose last word is a later mark is not counted as usable", got["usable"] == 1, got)
    cur = call(R, rid="cy_2.0")[1]
    stale = call(C, {"version": cur["version"] + 9, "from": "cy_1.0"}, rid="cy_2.0")
    check("POST carry refuses a stale version (409) and saves nothing",
          stale[0] == 409 and stale[1]["version"] == 0 and not os.path.exists(store("cy_2.0")), stale[:2])
    codes = [call(C, b, rid="cy_2.0")[0] for b in ({}, {"version": "0", "from": "cy_1.0"}, {"version": True, "from": "cy_1.0"}, [], {"version": 0})]
    codes.append(call(C, raw=b"{nope", rid="cy_2.0")[0])
    check("POST carry needs an integer version and the scan shown (400)", codes == [400] * 6, codes)
    code, got, _ = call(C, {"version": 0, "from": "cz_1.0"}, rid="cy_2.0")
    check("POST carry refuses when the source is no longer the one shown (409, carry_source_changed)",
          code == 409 and got.get("code") == "carry_source_changed" and not os.path.exists(store("cy_2.0")), (code, got))
    code, got, _ = call(C, {"version": 0, "from": "cy_1.0"}, rid="cy_2.0")
    saved = json.load(open(store("cy_2.0"))) if code == 200 else []
    one = saved[0] if saved else {}
    check("POST carry adds only the decisions that still hold, with where they came from",
          code == 200 and got["added"] == 1 and len(saved) == 1 and one["contest"] == contest["key"]
          and one["carried_from"] == "cy_1.0" and one["reviewer"] == "kim" and one["at"].endswith("Z")
          and got["entries"] == saved
          and got["from"] == expect and got["tabs"]["decided"] == 1 and got["tabs"]["decide"] == 1
          and not [i for i in call(R, rid="cy_2.0")[1]["items"] if i["key"] == "pkg:x/libbar" and i["state"] == "decided"],
          (code, got, saved))
    doc = call(R, rid="cy_2.0")[1]
    check("a carried decision is listed with its source in the review", doc["decisions"][0]["carried_from"] == "cy_1.0", doc)
    code, again, _ = call(C, {"version": got["version"], "from": "cy_1.0"}, rid="cy_2.0")
    code2, offer, _ = call(C, rid="cy_2.0")
    check("carrying twice adds nothing the second time",
          code == 200 and again["added"] == 0 and again["version"] == got["version"]
          and len(json.load(open(store("cy_2.0")))) == 1 and offer["usable"] == 0 and offer["alreadyDecided"] == 1, (again, offer))
    # an item decided here is not overwritten by an earlier decision
    call(D, {"version": again["version"], "undo": True}, rid="cy_2.0")
    fresh = call(R, rid="cy_2.0")[1]
    call(D, {"version": fresh["version"], "entry": {"component": "pkg:x/libfoo", "decision": "coincidence", "reviewer": "park"}}, rid="cy_2.0")
    offer = call(C, rid="cy_2.0")[1]
    check("an item already decided in this scan is counted as such and not offered",
          offer["usable"] == 1 and offer["alreadyDecided"] == 0 and offer["needsRecheck"] == 1, offer)
    # a later mark made here is the reviewer's own word: a carry does not overwrite it
    cur = call(R, rid="cy_2.0")[1]
    call(D, {"version": cur["version"], "entry": {"contest": contest["key"], "decision": "later", "reviewer": "park"}}, rid="cy_2.0")
    offer = call(C, rid="cy_2.0")[1]
    cur = call(R, rid="cy_2.0")[1]
    code, got, _ = call(C, {"version": cur["version"], "from": "cy_1.0"}, rid="cy_2.0")
    check("an item marked later in this scan is not carried over",
          offer["usable"] == 0 and code == 200 and got["added"] == 0 and got["entries"] == [], (offer, code, got))
    call(D, {"version": got["version"], "undo": True}, rid="cy_2.0")
    big = call(R, rid="cy_2.0")[1]
    filler = {"component": "pkg:x/filler", "decision": "coincidence", "reason": "x" * 1900}
    n = 8 * 1024 * 1024 // len(json.dumps(filler) + ", ") - 1
    body = json.dumps([filler] * n)
    body = body[:-1] + " " * (8 * 1024 * 1024 - 100 - len(body)) + "]"
    keep = open(store("cy_2.0")).read()
    open(store("cy_2.0"), "w").write(body)
    version = call(R, rid="cy_2.0")[1]["version"]
    code = call(C, {"version": version, "from": "cy_1.0"}, rid="cy_2.0")[0]
    check("a full decisions file refuses a carry (413) and stays as it was", code == 413 and open(store("cy_2.0")).read() == body, code)
    open(store("cy_2.0"), "w").write(keep)

    check("a scan of another project is not offered", call(C, rid="cz_1.0")[1] == {"from": None},
          call(C, rid="cz_1.0"))
    check("a scan with no earlier scan of its project gets from null", call(C, rid="cl_1.0")[1] == {"from": None},
          call(C, rid="cl_1.0"))
    check("an earlier scan is not offered the decisions of a later one", call(C, rid="cy_1.0")[1] == {"from": None},
          call(C, rid="cy_1.0"))
    code, got, _ = call(C, {"version": 0, "from": "cy_1.0"}, rid="cl_1.0")
    check("POST carry with no earlier scan is refused (404)", code == 404 and got.get("code") == "no_carry_source", (code, got))
    codes = [call(C, rid=r)[0] for r in ("../../etc", "cy_1.0/../cy_2.0", "a%2Fb", "..", "cy_1.0\\x")]
    codes += [call(C, {"version": 0, "from": "x"}, rid=r)[0] for r in ("../../etc", "cy_1.0/../cy_2.0", "..")]
    # ".." is made of allowed characters and names no scan: it reads nothing (404), as on every other review endpoint
    check("carry refuses a scan id with path characters (400) and reads nothing for a dot-only one",
          codes == [400, 400, 400, 404, 400, 400, 400, 404], codes)
    codes = [call(C, rid="nothing_1.0")[0], call(C, {"version": 0, "from": "x"}, rid="nothing_1.0")[0]]
    check("carry answers 404 for a scan with no review data", codes == [404, 404], codes)
    codes = [call(C, headers={"Sec-Fetch-Site": "cross-site"})[0], call(C, headers={"Origin": "http://evil.example"})[0],
             call(C, {"version": 0, "from": "x"}, headers={"Sec-Fetch-Site": "cross-site"})[0]]
    check("carry refuses another site and another origin (403)", codes == [403] * 3, codes)
    # the request names a scan to read, never a path: another id in the query changes nothing
    code, got, _ = call(C, rid="cy_2.0", source="cz_1.0", folder="/etc")
    check("the carry source cannot be named in the request", got["from"]["id"] == "cy_1.0", got)
elif sys.argv[3] == "carry2":
    C = "/match-review/carry"
    # two scans of one project from the same second: only the later id can take from the other
    a, b = call(C, rid="cs_a1.0")[1], call(C, rid="cs_b1.0")[1]
    check("two scans from the same second are not each other's source",
          a == {"from": None} and b["from"]["id"] == "cs_a1.0", (a, b))
    # more scans than the recent list holds: the source is still found
    code, got, _ = call(C, rid="mn_99")
    check("a source older than the recent-scan list is still found", code == 200 and got["from"]
          and got["from"]["id"] == "mn_00" and got["usable"] == 1, (code, got))
    # the normal decide endpoint never says a decision was carried over
    doc = call(R, rid="cs_b1.0")[1]
    item = next(i for i in doc["items"] if i["key"] == "pkg:x/libbar")
    code, got, _ = call(D, {"version": doc["version"], "entry": {"component": "pkg:x/libbar", "decision": "coincidence",
                      "carried_from": "cs_a1.0"}}, rid="cs_b1.0")
    check("a decision saved through the decide endpoint carries no carried_from",
          code == 200 and "carried_from" not in got["entry"] and "carried_from" not in call(R, rid="cs_b1.0")[1]["decisions"][0], (code, got))
    code, got, _ = call(I, [{"component": "pkg:x/libfoo", "decision": "coincidence", "carried_from": "cs_a1.0"}], rid="cs_b1.0")
    check("import keeps carried_from", code == 200 and call(R, rid="cs_b1.0")[1]["decisions"][-1].get("carried_from") == "cs_a1.0", (code, got))
    # a carried origin decision is completed again against the candidates as they are now
    code, got, _ = call(C, rid="og_n.0")
    code2, done, _ = call(C, {"version": 0, "from": got["from"]["id"]}, rid="og_n.0") if got.get("from") else (0, {}, 0)
    e = (done.get("entries") or [{}])[0]
    check("a carried origin decision is completed against the current candidates",
          code == 200 and code2 == 200 and e.get("component") == "pkg:x/permis" and e.get("version") == "1"
          and [o["purl"] for o in e.get("others", [])] == ["pkg:x/strong"] and e.get("needs_sample") is True
          and e.get("reviewer") == "kim" and e.get("at") == "2026-01-02T03:04:05Z" and e.get("carried_from") == "og_o.0",
          (code, got, code2, done))
elif sys.argv[3] == "nodata":
    kw = {"rid": "nd_1.0"}
    code = call("/match-decisions", [{"component": "pkg:x/ssl", "decision": "coincidence"}], **kw)[0]
    after = call("/scan", **kw)[1]["scanoss"]
    check("without review data an applied file is not saved as decisions",
          code == 200 and not os.path.exists(os.path.join(OUT, "nd_1.0", "nd_1.0_match_decisions.json"))
          and after["counts"]["decided"] == 1 and "reviewData" not in after, (code, after))
    code = call("/match-decisions", [{"component": "pkg:x/ssl", "decision": "later"},
                                     {"component": "pkg:x/other", "decision": "coincidence"}], **kw)[0]
    after = call("/scan", **kw)[1]["scanoss"]
    check("so a decision taken out of the file is no longer counted", code == 200 and after["counts"]["decided"] == 1, (code, after))
PY
mr_report < <(python3 -I "$WORK/mr.py" "$BASE" "$OUT" main 2>&1 || echo "no|the review checks stopped early|see above")
seq 1 80 | sed 's/^/more bar /' > "$WORK/mrsrc/src/d.c"
sed 's#^{#{"src/d.c":[{"id":"snippet","matched":"70%","lines":"1-60","component":"libbar","version":"3.0","purl":["pkg:x/libbar"],"licenses":[{"name":"GPL-2.0-only"}]}],#' \
    "$MR/mr_1.0_vendored_raw.json" > "$WORK/mr.raw" && cp "$WORK/mr.raw" "$MR/mr_1.0_vendored_raw.json"
mr_data || fail "could not rewrite the review data"
mr_report < <(python3 -I "$WORK/mr.py" "$BASE" "$OUT" changed 2>&1 || echo "no|the recheck checks stopped early|see above")
mr_report < <(python3 -I "$WORK/mr.py" "$BASE" "$OUT" private 2>&1 || echo "no|the private file checks stopped early|see above")

# two component names under one purl, and the same scan without review data
SK="$OUT/sk_1.0"; ND="$OUT/nd_1.0"; mkdir -p "$SK" "$ND"
for d in "$SK/sk_1.0" "$ND/nd_1.0"; do
    echo '{"components":[]}' > "${d}_vendored.cdx.json"
    echo '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"ssl-a","properties":[{"name":"bomlens:identifiedBy","value":"scanoss"}]},{"type":"library","name":"other","properties":[{"name":"bomlens:identifiedBy","value":"scanoss"}]}]}' > "${d}_bom.json"
done
echo '{"src/a.c":[{"id":"snippet","matched":"90%","lines":"1-60","component":"ssl-a","version":"1","purl":["pkg:x/ssl"],"licenses":[]}],
 "src/c.c":[{"id":"snippet","matched":"90%","lines":"1-60","component":"ssl-b","version":"1","purl":["pkg:x/ssl"],"licenses":[]}]}' > "$SK/sk_1.0_vendored_raw.json"
echo '{"src/a.c":[{"id":"snippet","matched":"90%","lines":"1-60","component":"ssl-a","version":"1","purl":["pkg:x/ssl"],"licenses":[]}],
 "src/c.c":[{"id":"snippet","matched":"90%","lines":"1-60","component":"other","version":"1","purl":["pkg:x/other"],"licenses":[]}]}' > "$ND/nd_1.0_vendored_raw.json"
echo '<!DOCTYPE html><p>review</p>' > "$ND/nd_1.0_vendored_review.html"
python3 "$ROOT_DIR/docker/lib/snippet-review.py" index "$SK/sk_1.0_vendored_raw.json" --root "$WORK/mrsrc" --texts-out "$SK/sk_1.0_vendored_texts.json" > "$SK/sk_1.0_vendored_review.json"
mr_report < <(python3 -I "$WORK/mr.py" "$BASE" "$OUT" shared 2>&1 || echo "no|the shared key checks stopped early|see above")
mr_report < <(python3 -I "$WORK/mr.py" "$BASE" "$OUT" nodata 2>&1 || echo "no|the no-data checks stopped early|see above")

# the same project scanned twice, another project, and a scan on its own: what an
# earlier scan's decisions can do for a later one (GET and POST /match-review/carry)
mk_carry() {  # <id> <project> <version> <seconds ago> <extra raw entry or empty>
    local id="$1" dir="$OUT/$1"
    mkdir -p "$dir"
    echo '{"components":[]}' > "$dir/${id}_vendored.cdx.json"
    printf '{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"application","name":"%s","version":"%s"}},"components":[]}\n' "$2" "$3" > "$dir/${id}_bom.json"
    echo "{$5\"src/a.c\":[{\"id\":\"file\",\"matched\":\"100%\",\"lines\":\"all\",\"component\":\"libfoo\",\"version\":\"1\",\"purl\":[\"pkg:x/libfoo\"],\"licenses\":[{\"name\":\"MIT\"}]}],
 \"src/c.c\":[{\"id\":\"snippet\",\"matched\":\"62%\",\"lines\":\"10-60\",\"component\":\"libbar\",\"version\":\"3.0\",\"purl\":[\"pkg:x/libbar\"],\"licenses\":[{\"name\":\"GPL-2.0-only\"}]}],
 \"src/m.c\":[{\"id\":\"snippet\",\"matched\":\"90%\",\"lines\":\"1-30\",\"component\":\"permis\",\"version\":\"1\",\"purl\":[\"pkg:x/permis\"],\"licenses\":[{\"name\":\"MIT\"}]},
            {\"id\":\"snippet\",\"matched\":\"85%\",\"lines\":\"1-30\",\"component\":\"strong\",\"version\":\"2\",\"purl\":[\"pkg:x/strong\"],\"licenses\":[{\"name\":\"GPL-3.0-only\"}]}]}" > "$dir/${id}_vendored_raw.json"
    python3 "$ROOT_DIR/docker/lib/snippet-review.py" stamp "$dir/${id}_vendored_raw.json" --root "$WORK/mrsrc" \
    && python3 "$ROOT_DIR/docker/lib/snippet-review.py" index "$dir/${id}_vendored_raw.json" --root "$WORK/mrsrc" > "$dir/${id}_vendored_review.json" \
    && python3 "$ROOT_DIR/docker/lib/snippet-review.py" texts "$dir/${id}_vendored_raw.json" --root "$WORK/mrsrc" > "$dir/${id}_vendored_texts.json" \
    || fail "could not write the review data of $id"
    python3 -c 'import os, sys, time; t = time.time() - int(sys.argv[2]); os.utime(sys.argv[1], (t, t))' "$dir/${id}_bom.json" "$4"
}
D_C='"src/d.c":[{"id":"snippet","matched":"70%","lines":"1-60","component":"libbar","version":"3.0","purl":["pkg:x/libbar"],"licenses":[{"name":"GPL-2.0-only"}]}],'
mk_carry cy_1.0 carryproj 1.0 7200 ""
mk_carry cy_2.0 carryproj 2.0 3600 "$D_C"
mk_carry cz_1.0 otherproj 1.0 7200 ""
mk_carry cl_1.0 loneproj 1.0 3600 ""
mr_report < <(python3 -I "$WORK/mr.py" "$BASE" "$OUT" carry 2>&1 || echo "no|the carry checks stopped early|see above")
# same second, more than the recent list, and an origin decision from stale data
mk_carry cs_a1.0 sameproj 1.0 1800 ""
mk_carry cs_b1.0 sameproj 1.0 1800 ""
cp -p "$OUT/cs_a1.0/cs_a1.0_bom.json" "$WORK/stamp.ref" && touch -r "$WORK/stamp.ref" "$OUT/cs_b1.0/cs_b1.0_bom.json"
echo '[{"component":"pkg:x/libfoo","decision":"coincidence","reviewer":"kim","at":"2026-01-02T03:04:05Z"}]' > "$OUT/cs_a1.0/cs_a1.0_match_decisions.json"
mk_carry mn_00 manyproj 1.0 90000 ""
echo '[{"component":"pkg:x/libfoo","decision":"coincidence","reviewer":"kim","at":"2026-01-02T03:04:05Z"}]' > "$OUT/mn_00/mn_00_match_decisions.json"
for n in $(seq 1 22); do
    f="$OUT/mn_$(printf %02d "$n")"; mkdir -p "$f"
    printf '{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"application","name":"manyproj","version":"1.%s"}},"components":[]}\n' "$n" > "$f/mn_$(printf %02d "$n")_bom.json"
    python3 -c 'import os, sys, time; t = time.time() - 80000 + int(sys.argv[2]); os.utime(sys.argv[1], (t, t))' "$f/mn_$(printf %02d "$n")_bom.json" "$n"
done
mk_carry mn_99 manyproj 2.0 100 ""
# a stored origin decision whose candidates have since changed (an old version and no others)
mk_carry og_o.0 origproj 1.0 7200 ""
mk_carry og_n.0 origproj 2.0 3600 ""
python3 - "$OUT" <<'PY'
import json, sys
raw = json.load(open(sys.argv[1] + "/og_o.0/og_o.0_vendored_review.json"))
contest = next(i for i in raw["items"] if i["kind"] == "contest")
json.dump([{"contest": contest["key"], "decision": "origin", "choice": "pkg:x/permis", "reason": "header", "reviewer": "kim",
            "at": "2026-01-02T03:04:05Z", "version": "stale", "others": [{"purl": "pkg:x/strong", "version": "old", "license": "old"}], "component": "pkg:x/permis"}],
          open(sys.argv[1] + "/og_o.0/og_o.0_match_decisions.json", "w"))
PY
mr_report < <(python3 -I "$WORK/mr.py" "$BASE" "$OUT" carry2 2>&1 || echo "no|the second carry checks stopped early|see above")
rm -rf "$OUT"/cy_1.0 "$OUT"/cy_2.0 "$OUT"/cz_1.0 "$OUT"/cl_1.0 "$OUT"/cs_a1.0 "$OUT"/cs_b1.0 "$OUT"/mn_* "$OUT"/og_o.0 "$OUT"/og_n.0

# The review's parsed files: one slow read must not hold up another, a replaced
# file is read again, and two groups of one key always get their own id.
mkdir -p "$WORK/cache"
if python3 -I - "$ROOT_DIR" "$WORK/cache" 2>"$WORK/cache.log" <<'PY'
import builtins, json, os, sys, threading
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
slow, quick = (os.path.join(sys.argv[2], n) for n in ("slow.json", "quick.json"))
for p in (slow, quick):
    with open(p, "w") as fh:
        fh.write('{"n": 1}')
real_load, started, release, loads = json.load, threading.Event(), threading.Event(), []

def load(fh):
    loads.append(fh.name)
    if fh.name == slow:
        started.set()
        assert release.wait(10)
    return real_load(fh)

server.json.load = load
cache = server._JsonFileCache(4, 1 << 20)
waiting = [threading.Thread(target=cache.get, args=(slow,)) for _ in range(3)]
waiting[0].start()
assert started.wait(10)
[t.start() for t in waiting[1:]]
other = threading.Thread(target=cache.get, args=(quick,))
other.start()
other.join(5)
assert not other.is_alive(), "one file's read held up another"
release.set()
[t.join(10) for t in waiting]
assert loads.count(slow) == 1 and loads.count(quick) == 1, loads

stamp = os.stat(quick).st_mtime_ns
with open(quick + ".new", "w") as fh:
    fh.write('{"n": 2}')
os.utime(quick + ".new", ns=(stamp, stamp))
os.replace(quick + ".new", quick)   # same size and time, another file
assert cache.get(quick) == {"n": 2}

a = server.match_item_view({"kind": "group", "key": "pkg:x/a", "shared": True, "name": "one", "tier": "auto", "files": []}, [])
b = server.match_item_view({"kind": "group", "key": "pkg:x/a", "shared": True, "tier": "auto", "files": [{"rkey": "r2", "akey": ""}]}, [])
assert a["id"] == "pkg:x/a|one" and b["id"] == "pkg:x/a|r2", (a["id"], b["id"])
PY
then pass "the review's file cache reads side by side and reloads a replaced file, and shared keys keep their own id"
else fail "review file cache or item id" "$(tail -5 "$WORK/cache.log")"; fi

# -- the matched original, fetched on demand (POST /match-review/origin) --
# The stub is an HTTPS proxy on this machine that answers for every host itself,
# and the server under test has DNS switched off: nothing leaves the machine.
cat > "$WORK/origin.py" <<'PY'
import hashlib, io, json, os, socket, ssl, subprocess, sys, tarfile, threading, time, urllib.error, urllib.parse, urllib.request, zipfile
ROOT, WORK = sys.argv[1], sys.argv[2]
OUT = os.path.join(WORK, "origin-out")
RUN = os.path.join(OUT, "og_1.0")
os.makedirs(RUN)

def check(name, cond, detail=""):
    print("ok|%s" % name if cond else "no|%s|%s" % (name, str(detail).replace("\n", " ")[:400]), flush=True)

cnf, key, cert = (os.path.join(WORK, n) for n in ("tls.cnf", "tls.key", "tls.crt"))
HOSTS = ("api.osskb.org", "api.scanoss.com", "engine.example.test", "files.example.test", "raw.githubusercontent.com")
PUBLIC = "93.184.216.34"   # what the fake resolver answers; nothing ever connects to it
with open(cnf, "w") as fh:
    fh.write("[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=stub\n[ext]\n"
             "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature,keyEncipherment,keyCertSign\n"
             "extendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n"
             "subjectAltName=%s\n" % ",".join("DNS:" + h for h in HOSTS))
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-config", cnf,
                "-keyout", key, "-out", cert], check=True, capture_output=True)

def body(name):
    return ("// %s\nint %s(void) { return 1; }\n" % (name, name)).encode()

def md5(data):
    return hashlib.md5(data).hexdigest()

def tgz(members, link=None):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tf:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        if link:
            info = tarfile.TarInfo(link)
            info.type, info.linkname = tarfile.SYMTYPE, "/etc/passwd"
            tf.addfile(info)
    return out.getvalue()

def zipped(members):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members:
            zf.writestr(name, data)
    return out.getvalue()

ROUTES = {  # (host, path): (status, headers, body)
    ("api.osskb.org", "/file_contents/direct"): (200, {}, body("direct")),
    ("api.osskb.org", "/file_contents/denied"): (403, {}, b'{"error":"Endpoint access denied"}'),
    ("api.osskb.org", "/file_contents/suspended"): (410, {}, b'{"status":"error","error":{"code":"OSSKB_SUSPENDED"}}'),
    ("files.example.test", "/dl/lib-1.0.tar.gz"): (200, {}, tgz([("lib-1.0/src/tar.c", body("tar"))], "lib-1.0/src/link.c")),
    ("files.example.test", "/dl/lib-1.0.zip"): (200, {}, zipped([("lib-1.0/src/zip.c", body("zip"))])),
    ("raw.githubusercontent.com", "/acme/repo/v1.0/src/repo.c"): (200, {}, body("repo")),
    ("files.example.test", "/other"): (200, {}, b"something else\n"),
    ("files.example.test", "/big"): (200, {"Content-Length": str(5 * 1024 * 1024)}, b""),
    ("files.example.test", "/stream"): (200, {"Content-Length": None}, b"x" * (4 * 1024 * 1024 + 10)),
    ("files.example.test", "/hop"): (302, {"Location": "https://files.example.test/dl/hop.c"}, b""),
    ("files.example.test", "/dl/hop.c"): (200, {}, body("hop")),
    ("files.example.test", "/inside"): (302, {"Location": "https://127.0.0.1/secret"}, b""),
    ("files.example.test", "/plain"): (302, {"Location": "http://files.example.test/dl/hop.c"}, b""),
    ("files.example.test", "/broken"): (500, {}, b""),
    ("api.osskb.org", "/file_contents/redirect"): (302, {"Location": "https://files.example.test/dl/hop.c"}, b""),
    ("engine.example.test", "/file_contents/redirect"): (302, {"Location": "https://files.example.test/dl/hop.c"}, b""),
    ("engine.example.test", "/file_contents/moved"): (302, {"Location": "https://ENGINE.example.test:443/dl/hop.c"}, b""),
    ("engine.example.test", "/dl/hop.c"): (200, {}, body("hop")),
    ("api.scanoss.com", "/file_contents/direct"): (200, {}, body("direct")),
    ("engine.example.test", "/file_contents/direct"): (200, {}, body("direct")),
}
seen = []  # (host, path, key header)
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(cert, key)

def head(conn):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(1)
        if not chunk:
            return None
        data += chunk
    return data.decode("latin-1")

def serve(conn):
    try:
        first = head(conn)
        if not first or not first.startswith("CONNECT "):
            return
        host = first.split()[1].rsplit(":", 1)[0]
        if host == "mute.example.test":      # the proxy never answers the CONNECT
            time.sleep(30)
            return
        if host == "down.example.test":
            conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            return
        conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        if host == "stall.example.test":     # the TLS handshake never happens
            time.sleep(30)
            return
        answer(tls.wrap_socket(conn, server_side=True), host)
    except (OSError, ssl.SSLError, AttributeError, IndexError):
        pass
    finally:
        conn.close()

def answer(conn, host):
    try:
        lines = head(conn).split("\r\n")
        path = lines[0].split()[1]
        got = {l.split(":", 1)[0].lower(): l.split(":", 1)[1].strip() for l in lines[1:] if ":" in l}
        seen.append((host, path, got.get("x-api-key")))
        if path == "/file_contents/needkey":   # a service that serves the content only with the right key
            ok = got.get("x-api-key") == "ui-key" and got.get("x-session") == "ui-key"
            data = body("needkey") if ok else b""
            conn.sendall(b"HTTP/1.1 %d X\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % (200 if ok else 401, len(data)) + data)
            return
        if path in ("/drip-head", "/drip-body"):   # one byte at a time, for much longer than allowed
            start = b"HTTP/1.1 200 X\r\nX-Slow: " if path == "/drip-head" else b"HTTP/1.1 200 X\r\n\r\n"
            conn.sendall(start)
            for _ in range(200):
                time.sleep(0.1)
                conn.sendall(b"a")
            return
        status, headers, data = ROUTES.get((host, path), (404, {}, b""))
        headers = dict({"Content-Length": str(len(data)), "Connection": "close"}, **headers)
        reply = "HTTP/1.1 %d X\r\n%s\r\n" % (status, "".join("%s: %s\r\n" % h for h in headers.items() if h[1] is not None))
        conn.sendall(reply.encode() + data)
    except (OSError, ssl.SSLError, AttributeError, IndexError):
        pass
    finally:
        conn.close()

listener = socket.create_server(("127.0.0.1", 0))
def accept():
    while True:
        conn = listener.accept()[0]
        threading.Thread(target=serve, args=(conn,), daemon=True).start()
threading.Thread(target=accept, daemon=True).start()

API, FILES = "https://api.osskb.org", "https://files.example.test"
# name: (what is hashed, extra fields of the match)
CASES = {
    "direct": (body("direct"), {"file_url": API + "/file_contents/direct"}),
    "tar": (body("tar"), {"file_url": API + "/file_contents/denied", "url": FILES + "/dl/lib-1.0.tar.gz", "file": "src/tar.c"}),
    "zip": (body("zip"), {"url": FILES + "/dl/lib-1.0.zip", "file": "src/zip.c"}),
    "link": (b"root", {"url": FILES + "/dl/lib-1.0.tar.gz", "file": "src/link.c"}),
    "repo": (body("repo"), {"purl": ["pkg:github/acme/repo"], "url": "https://github.com/acme/repo", "file": "src/repo.c"}),
    "wrong": (body("wrong"), {"file_url": FILES + "/other"}),
    "big": (body("big"), {"file_url": FILES + "/big"}),
    "stream": (body("stream"), {"file_url": FILES + "/stream"}),
    "hop": (body("hop"), {"file_url": FILES + "/hop"}),
    "inside": (body("inside"), {"file_url": FILES + "/inside"}),
    "plain": (body("plain"), {"file_url": FILES + "/plain"}),
    "private": (body("private"), {"file_url": "https://private.example.test/f"}),
    "loopback": (body("loopback"), {"file_url": "https://127.0.0.1:443/f"}),
    "mapped": (body("mapped"), {"file_url": "https://[::ffff:169.254.169.254]/f"}),
    "spelled": (body("spelled"), {"file_url": "https://0x7f.1/f"}),
    "scheme": (body("scheme"), {"file_url": "file:///etc/passwd"}),
    "broken": (body("broken"), {"file_url": FILES + "/broken"}),
    "down": (body("down"), {"file_url": "https://down.example.test/f"}),
    "nowhere": (body("nowhere"), {}),
    "refused": (body("refused"), {"file_url": API + "/file_contents/denied"}),
    "suspended": (body("suspended"), {"file_url": API + "/file_contents/suspended"}),
    "suspended_then_missing": (body("suspended_then_missing"), {"file_url": API + "/file_contents/suspended",
                            "url": "http://files.example.test/a.tar.gz", "purl": ["pkg:github/acme/susp"], "file": "src/gone.c"}),
    "suspended_then_found": (body("tar"), {"file_url": API + "/file_contents/suspended",
                            "url": FILES + "/dl/lib-1.0.tar.gz", "file": "src/tar.c"}),
    "gone": (body("gone"), {"file_url": API + "/file_contents/denied", "url": "http://files.example.test/a.tar.gz",
                            "purl": ["pkg:github/acme/gone"], "file": "src/gone.c"}),
    "badurl": (body("badurl"), {"url": "https://[nope/a.tar.gz", "file": "src/badurl.c"}),
    "needkey": (body("needkey"), {"file_url": "https://api.scanoss.com/file_contents/needkey"}),
}
raw = {}
for name, (data, extra) in CASES.items():
    m = {"id": "file", "matched": "100%", "lines": "all", "component": name, "version": "1.0",
         "purl": ["pkg:x/" + name], "licenses": [{"name": "MIT"}], "file_hash": md5(data)}
    m.update(extra)
    raw["src/%s.c" % name] = [m]
base = os.path.join(RUN, "og_1.0")
json.dump(raw, open(base + "_vendored_raw.json", "w"))
open(base + "_bom.json", "w").write('{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}')
with open(base + "_vendored_review.json", "w") as fh:
    subprocess.run([sys.executable, os.path.join(ROOT, "docker/lib/snippet-review.py"), "index",
                    base + "_vendored_raw.json", "--root", WORK], check=True, stdout=fh)

WRAP = """
import runpy, socket, sys
real = socket.getaddrinfo
def offline(host, *a, **k):
    if host in (None, "", "127.0.0.1", "0.0.0.0", "localhost"):
        return real(host, *a, **k)
    if host == "private.example.test":
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.1.2.3", 443))]
    if host in ("files.example.test", "down.example.test"):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
    raise socket.gaierror("no DNS in this test")
socket.getaddrinfo = offline
sys.argv = [sys.argv[1]]
runpy.run_path(sys.argv[0], run_name="__main__")
"""

def start(key="stub-key", **extra):
    with socket.create_server(("127.0.0.1", 0)) as s:
        port = s.getsockname()[1]
    env = {k: v for k, v in os.environ.items()
           if k.upper() not in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY")
           and not k.startswith(("SCANOSS_", "BOMLENS_")) and k != "EXTERNAL_LOOKUP"}
    env.update(SBOM_OUTPUT_DIR=OUT, UI_PORT=str(port), SSL_CERT_FILE=cert,
               HTTPS_PROXY="http://127.0.0.1:%d" % listener.getsockname()[1], **extra)
    if key:
        env["SCANOSS_API_KEY"] = key
    proc = subprocess.Popen([sys.executable, "-c", WRAP, os.path.join(ROOT, "docker/web/server.py")],
                            env=env, stdout=subprocess.DEVNULL, stderr=open(os.path.join(WORK, "origin.log"), "a"))
    web = "http://127.0.0.1:%d" % port
    for _ in range(100):
        try:
            opener.open(web + "/capabilities").read()
            break
        except OSError:
            time.sleep(0.1)
    return proc, web

opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

def call(web, path, data=None, headers=None):
    req = urllib.request.Request(web + path, data=data, headers=headers or {}, method="GET" if data is None else "POST")
    try:
        with opener.open(req) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()

def origin(web, name, position=0, headers=None, **more):
    ident = raw["src/%s.c" % name][0]["purl"][0] if "src/%s.c" % name in raw else "pkg:x/" + name
    payload = dict({"item": ident, "file": position}, **more)
    code, data = call(web, "/match-review/origin?id=og_1.0", json.dumps(payload).encode(), headers)
    return code, json.loads(data)

proc, web = start()
try:
    code, got = origin(web, "direct")
    check("the original comes from file_url of the public service, which gets no key", code == 200 and got["source"] == "file_url"
          and got["text"] == body("direct").decode() and got["cached"] is False
          and seen == [("api.osskb.org", "/file_contents/direct", None)], (code, got, seen))
    count = len(seen)
    code, got = origin(web, "direct")
    check("a second request reads the copy in the run folder", code == 200 and got["cached"] is True
          and got["text"] == body("direct").decode() and len(seen) == count, (code, got))
    del seen[:]
    code, got = origin(web, "tar")
    check("a refused file_url falls back to the release archive", code == 200 and got["source"] == "archive"
          and got["text"] == body("tar").decode(), (code, got))
    check("the key goes neither to the public service nor to the archive host",
          [k for h, _, k in seen] == [None, None], seen)
    code, got = origin(web, "zip")
    check("a zip archive is read too", code == 200 and got["source"] == "archive", (code, got))
    code, got = origin(web, "repo")
    check("a GitHub component falls back to the file at the version tag",
          code == 200 and got["source"] == "repository" and got["text"] == body("repo").decode(), (code, got))
    code, got = origin(web, "hop")
    check("a redirect to a public https address is followed", code == 200 and got["text"] == body("hop").decode(), (code, got))
    for name, status, want in (("wrong", 422, "hash_mismatch"), ("big", 422, "too_large"), ("stream", 422, "too_large"),
                               ("link", 404, "not_found"), ("nowhere", 404, "not_found"), ("broken", 502, "upstream"),
                               ("down", 502, "offline"), ("inside", 422, "blocked"), ("plain", 422, "blocked"),
                               ("private", 422, "blocked"), ("loopback", 422, "blocked"), ("mapped", 422, "blocked"),
                               ("scheme", 422, "blocked"), ("spelled", 422, "blocked"),
                               ("refused", 502, "upstream"), ("gone", 404, "not_found"), ("badurl", 422, "blocked")):
        code, got = origin(web, name)
        check("%s: %d %s with a reason" % (name, status, want),
              code == status and got.get("code") == want and got.get("error") and "text" not in got, (code, got))
    code, got = origin(web, "suspended")
    check("the suspended public service is named with how to set an endpoint",
          code == 502 and got.get("code") == "suspended" and "OSSKB service is suspended" in got.get("error", "")
          and "SCANOSS_API_URL" in got.get("error", ""), (code, got))
    code, got = origin(web, "suspended_then_missing")
    check("a later 404 does not hide the suspended public service",
          code == 502 and got.get("code") == "suspended", (code, got))
    code, got = origin(web, "suspended_then_found")
    check("an alternative download still wins over the suspended public service",
          code == 200 and got.get("source") == "archive", (code, got))
    del seen[:]
    code, got = origin(web, "wrong", url=FILES + "/dl/hop.c", file_url=FILES + "/dl/hop.c")
    check("an address in the request is not used", code == 422 and [p for _, p, _ in seen] == ["/other"], (code, got, seen))
    codes = [origin(web, "nothing")[0], origin(web, "direct", 9)[0]]
    check("an unknown item or file is 404", codes == [404, 404], codes)
    codes = [origin(web, "direct", p)[0] for p in (-1, "0", True)]
    codes.append(call(web, "/match-review/origin?id=og_1.0", b"{}")[0])
    check("a request without an item and a file position is 400", codes == [400] * 4, codes)
    codes = [origin(web, "direct", headers=h)[0] for h in ({"Sec-Fetch-Site": "cross-site"}, {"Origin": "http://evil.example"})]
    check("another site and another origin are refused (403)", codes == [403, 403], codes)
    codes = []
    listed = call(web, "/results?id=og_1.0")[1].decode()
    bundle = zipfile.ZipFile(io.BytesIO(call(web, "/download-all?id=og_1.0")[1])).namelist()
    kept = [n for n in os.listdir(RUN) if n.endswith("_match_originals.json")]
    codes += [call(web, "/file?id=og_1.0&name=" + n)[0] for n in kept]
    check("the kept originals are not served, listed or bundled", set(codes) == {404}
          and "og_1.0_%s_match_originals.json" % md5(body("direct")) in kept
          and "_match_originals" not in listed + " ".join(bundle), (codes, listed, bundle))
    code, data = call(web, "/match-review?id=og_1.0")
    check("the queue the browser reads holds no file_url", code == 200 and b"file_contents" not in data, code)
finally:
    proc.terminate()
    proc.wait()

for name, env in (("BOMLENS_FETCH_ORIGINALS", {"BOMLENS_FETCH_ORIGINALS": "false"}),
                  ("EXTERNAL_LOOKUP", {"EXTERNAL_LOOKUP": "false"})):
    proc, web = start(**env)
    try:
        del seen[:]
        code, got = origin(web, "zip" if name == "EXTERNAL_LOOKUP" else "repo")
        kept = got.get("cached") is True
        code2, got2 = origin(web, "nowhere")
        check("%s=false fetches nothing; a kept copy is still shown" % name,
              code == 200 and kept and code2 == 403 and got2["code"] == "disabled" and not seen, (code, got, code2, got2, seen))
    finally:
        proc.terminate()
        proc.wait()

# a SCANOSS token entered on the screen for a scan fetches that scan's originals, and is kept only in memory
stub = os.path.join(WORK, "og-run-scan")
with open(stub, "w") as fh:
    fh.write("#!/bin/sh\nexit 0\n")
os.chmod(stub, 0o755)
proc, web = start(key=None, SBOM_RUN_SCAN=stub, SBOM_UI_HOST_DIR=WORK, SBOM_DOCKER_SOCK=os.path.join(WORK, "no-such.sock"))
def scan_with(token=None):
    query = "/scan-stream?project=og&version=1.0&source=current-dir&identify_vendored=true"
    if token:
        cred = json.loads(call(web, "/git-cred", json.dumps({"token": token}).encode(), {"Content-Type": "application/json"})[1])["credId"]
        query += "&scanoss_cred=" + cred
    call(web, query)
def kept_needkey():
    return [n for n in os.listdir(RUN) if md5(body("needkey")) in n]
try:
    del seen[:]
    before = origin(web, "needkey")
    scan_with("ui-key")
    del seen[:]
    code, got = origin(web, "needkey")
    sent = list(seen)
    del seen[:]
    origin(web, "refused")
    public = [k for h, _, k in seen if h == "api.osskb.org"]
    stored = [n for d, _, names in os.walk(OUT) for n in names if b"ui-key" in open(os.path.join(d, n), "rb").read()]
    check("the token entered for a scan fetches its originals from the host it scanned, and is not stored",
          before[1].get("code") == "blocked" and code == 200 and got["text"] == body("needkey").decode()
          and sent == [("api.scanoss.com", "/file_contents/needkey", "ui-key")] and public == [None] and not stored,
          (before, code, got, sent, public, stored))
    for n in kept_needkey():
        os.remove(os.path.join(RUN, n))
    scan_with()
    del seen[:]
    code, got = origin(web, "needkey")
    check("a later scan of the same run without a token no longer has it", got.get("code") == "blocked" and not seen,
          (code, got, seen))
finally:
    proc.terminate()
    proc.wait()

# a test-only setting in the server's environment reaches neither run-scan nor the separate containers' arguments
env_out = os.path.join(WORK, "og-run-scan.env")
stub = os.path.join(WORK, "env-run-scan")
with open(stub, "w") as fh:
    fh.write("#!/bin/sh\nenv > '%s'\n" % env_out)
os.chmod(stub, 0o755)
proc, web = start(key=None, SBOM_RUN_SCAN=stub, SBOM_UI_HOST_DIR=WORK, SBOM_DOCKER_SOCK=os.path.join(WORK, "no-such.sock"),
                  BOMLENS_TEST_SCANOSS_PYTHON=os.path.join(WORK, "sentinel-python"))
try:
    scan_with()
    with open(env_out) as fh:
        names = [line.split("=", 1)[0] for line in fh]
    passed = []
    for rel in ("scripts/bomlens.sh", "electron/lib/container.mjs", "docker/web/server.py"):
        with open(os.path.join(ROOT, rel)) as fh:
            passed += [rel for line in fh if "BOMLENS_TEST_" in line and not line.lstrip().startswith("#")
                       and 'startswith("BOMLENS_TEST_")' not in line]
    check("a BOMLENS_TEST_ setting of the server does not reach run-scan or the separate containers",
          "PROJECT_NAME" in names and not [n for n in names if n.startswith("BOMLENS_TEST_")] and not passed,
          ([n for n in names if n.startswith("BOMLENS_")], passed))
finally:
    proc.terminate()
    proc.wait()

import importlib.util
spec = importlib.util.spec_from_file_location("match_origin", os.path.join(ROOT, "docker/lib/match-origin.py"))
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
private = ["127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1",
           "::1", "fe80::1", "fd00::1", "::ffff:10.0.0.1", "2002:a00:1::", "64:ff9b::7f00:1", "not-an-address"]
check("only public addresses pass", not any(map(mod.public_address, private))
      and mod.public_address("8.8.8.8") and mod.public_address("2606:4700::1111"), [a for a in private if mod.public_address(a)])
def result(fn):
    try:
        return fn()
    except mod.OriginError as err:
        return err.code

# proxy: a name this machine cannot resolve goes to the proxy only when it is a known public host
real_dns, real_connect = socket.getaddrinfo, socket.create_connection
def no_dns(host, *a, **k):
    if host == "127.0.0.1":
        return real_dns(host, *a, **k)
    raise socket.gaierror("no DNS in this test")
def public_dns(host, *a, **k):
    if host == "127.0.0.1":
        return real_dns(host, *a, **k)
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC, 443))]
socket.getaddrinfo = no_dns
os.environ.update(HTTPS_PROXY="http://127.0.0.1:%d" % listener.getsockname()[1], SSL_CERT_FILE=cert)
for name in ("NO_PROXY", "no_proxy", "https_proxy"):
    os.environ.pop(name, None)

def passes(host, **env):
    with mod.Guard() as guard:
        return result(lambda: mod.check_url("https://%s/f" % host, guard, env) and "passed")

inside = ["intranet", "db.svc", "api.ns.svc.cluster.local", "vault.service.consul", "build.corp", "unknown.example.com",
          "metadata.google.internal"]
outside = ["raw.githubusercontent.com", "github.com", "api.osskb.org", "registry.npmjs.org"]
got = {h: passes(h) for h in inside + outside}
got["own"] = passes("scan.example.com", SCANOSS_API_URL="https://scan.example.com/api")
got["commercial"] = passes("api.scanoss.com", SCANOSS_API_KEY="k")
got["commercial without a key"] = passes("api.scanoss.com")
check("behind a proxy an unresolved name must be a known public host or the match service",
      all(got[h] == "blocked" for h in inside + ["commercial without a key"])
      and all(got[h] == "passed" for h in outside + ["own", "commercial"]), got)

# a key must not follow a redirect away from the service
socket.getaddrinfo = public_dns
del seen[:]
match = {"hash": md5(body("hop")), "file_url": "https://engine.example.test/file_contents/redirect"}
data = mod.fetch(match, {"SCANOSS_API_KEY": "stub-key", "SCANOSS_API_URL": "https://engine.example.test"})[0]
check("the key goes to the service and not to where it redirects", data == body("hop")
      and seen == [("engine.example.test", "/file_contents/redirect", "stub-key"),
                   ("files.example.test", "/dl/hop.c", None)], seen)
del seen[:]
match = {"hash": md5(body("hop")), "file_url": "https://engine.example.test/file_contents/moved"}
data = mod.fetch(match, {"SCANOSS_API_KEY": "stub-key", "SCANOSS_API_URL": "https://engine.example.test"})[0]
check("the key follows a redirect that stays on the same host", data == body("hop")
      and seen == [("engine.example.test", "/file_contents/moved", "stub-key"),
                   ("engine.example.test", "/dl/hop.c", "stub-key")], seen)

# the key goes only to the host it belongs to, never to the public service
def key_sent(host, env):
    del seen[:]
    result(lambda: mod.fetch({"hash": md5(body("direct")), "file_url": "https://%s/file_contents/direct" % host}, env))
    return [k for h, _, k in seen if h == host]
KEY = {"SCANOSS_API_KEY": "stub-key"}
OWN = dict(KEY, SCANOSS_API_URL="https://Engine.Example.Test.:443/api")
sent = {
    "key alone, commercial host": key_sent("api.scanoss.com", KEY),
    "key alone, public host": key_sent("api.osskb.org", KEY),
    "own engine, its host": key_sent("engine.example.test", OWN),
    "own engine, commercial host": key_sent("api.scanoss.com", OWN),
    "own engine, public host": key_sent("api.osskb.org", OWN),
    "public host set as the engine": key_sent("api.osskb.org", dict(KEY, SCANOSS_API_URL="https://api.osskb.org")),
    "unused scan URL, its host": key_sent("engine.example.test", dict(KEY, SCANOSS_SCAN_URL="https://engine.example.test")),
    "unused scan URL, commercial host": key_sent("api.scanoss.com", dict(KEY, SCANOSS_SCAN_URL="https://engine.example.test")),
}
check("the key is sent only to the host that scanned with it, never to the public service",
      sent == {"key alone, commercial host": ["stub-key"], "key alone, public host": [None],
               "own engine, its host": ["stub-key"], "own engine, commercial host": [None],
               "own engine, public host": [None], "public host set as the engine": [None],
               "unused scan URL, its host": [None], "unused scan URL, commercial host": ["stub-key"]}, sent)
heads = {h: mod._service_headers("https://%s/f" % h, KEY) for h in ("api.scanoss.com", "API.SCANOSS.COM.", "api.scanoss.com:443", "api.scanoss.com:8443", "api.osskb.org")}
check("the key host is compared without case, trailing dot or default port",
      [bool(v) for v in heads.values()] == [True, True, True, False, False]
      and heads["api.scanoss.com"] == {"x-api-key": "stub-key", "X-Session": "stub-key"}, heads)

# one deadline for the whole request, whatever is slow
mod.DEADLINE = 1.5
def timed(url, **more):
    start = time.monotonic()
    code = result(lambda: mod.fetch(dict({"hash": md5(b"x"), "file_url": url}, **more), {})[0])
    return code, round(time.monotonic() - start, 1)
for label, url in (("headers", FILES + "/drip-head"), ("body", FILES + "/drip-body"),
                   ("handshake", "https://stall.example.test/f"), ("proxy CONNECT", "https://mute.example.test/f")):
    if "example.test" in url and not url.startswith(FILES):
        socket.getaddrinfo = public_dns
    code, took = timed(url)
    check("a slow %s is cut off at the deadline" % label, code == "upstream" and took < 4, (code, took))

def hung_dns(host, *a, **k):
    if host == "127.0.0.1":
        return real_dns(host, *a, **k)
    time.sleep(10)
    raise socket.gaierror()
socket.getaddrinfo = hung_dns
code, took = timed(FILES + "/other")
check("a resolver that hangs is cut off at the deadline", code == "upstream" and took < 4, (code, took))
socket.getaddrinfo = public_dns

# waiting for a slot is bounded, and nothing is done for a client that left
mod.DEADLINE, mod.SLOT_WAIT = 30, 0.5
mod._SLOTS.acquire(), mod._SLOTS.acquire()
code, took = timed(FILES + "/other")
check("waiting for a download slot is bounded", code == "busy" and took < 4, (code, took))
del seen[:]
mod.SLOT_WAIT = 30
start = time.monotonic()
code = result(lambda: mod.fetch({"hash": md5(b"x"), "file_url": FILES + "/other"}, {},
                                gone=lambda: time.monotonic() - start > 0.3))
check("a request whose client left stops waiting for a slot", code == "busy"
      and time.monotonic() - start < 4 and not seen, (code, seen))
mod._SLOTS.release(), mod._SLOTS.release()
start = time.monotonic()
code = result(lambda: mod.fetch({"hash": md5(b"x"), "file_url": FILES + "/drip-body"}, {},
                                gone=lambda: time.monotonic() - start > 0.5))
check("a download stops when its client leaves, and its slot is free again", code == "upstream"
      and time.monotonic() - start < 4 and mod._SLOTS._value == 2, (code, mod._SLOTS._value))

# the same content is downloaded once, however many ask at once
cache_dir = os.path.join(WORK, "kept")
os.makedirs(cache_dir)
cache = os.path.join(cache_dir, "p_1" + mod.CACHE_SUFFIX)
del seen[:]
match = {"hash": md5(body("direct")), "file_url": API + "/file_contents/direct"}
got = []
threads = [threading.Thread(target=lambda: got.append(mod.original(match, cache, {}))) for _ in range(6)]
[t.start() for t in threads]
[t.join() for t in threads]
check("concurrent requests for one content share a single download", len(got) == 6 and len(seen) == 1
      and [g[2] for g in got].count(False) == 1 and not mod._KEY_LOCKS
      and os.listdir(cache_dir) == ["p_1_%s_match_originals.json" % match["hash"]], (len(seen), got[:2]))

# without a proxy the connection goes to the address that was checked
for name in ("HTTPS_PROXY",):
    os.environ.pop(name, None)
direct = socket.create_server(("127.0.0.1", 0))
def direct_accept():
    while True:
        conn = direct.accept()[0]
        try:
            answer(tls.wrap_socket(conn, server_side=True), "files.example.test")
        except (OSError, ssl.SSLError):
            pass
        conn.close()
threading.Thread(target=direct_accept, daemon=True).start()
dialled, asked = [], []
def to_stub(address, *a, **k):
    dialled.append(address)
    return real_connect(("127.0.0.1", direct.getsockname()[1]), *a, **k)
def counted_dns(host, *a, **k):
    if host != "127.0.0.1":
        asked.append(host)
    return public_dns(host, *a, **k)
socket.getaddrinfo, socket.create_connection = counted_dns, to_stub
data = result(lambda: mod.fetch({"hash": md5(body("hop")), "file_url": FILES + "/dl/hop.c"}, {})[0])
check("a direct connection dials the checked address and never resolves the name again", data == body("hop")
      and dialled == [(PUBLIC, 443)] and asked == ["files.example.test"], (data, dialled, asked))
code = result(lambda: mod.fetch({"hash": md5(b"x"), "file_url": "https://other.example.test/f"}, {}))
check("a certificate for another name is refused", code == "upstream", code)
socket.getaddrinfo, socket.create_connection = real_dns, real_connect

code = result(lambda: mod.fetch({"hash": md5(b"x"), "file_url": " "}, {}))
check("a blank file_url is no place to get the original from", code == "not_found", code)

# bombs
bomb = zipped([("a/x.c", b"\0" * (64 << 20))])
check("a zip member far over the size limit is not unpacked",
      len(bomb) < 1 << 20 and result(lambda: mod.from_archive(bomb, "a.zip", "x.c", md5(b"x"))) == "too_large", len(bomb))
mod.MAX_MEMBERS = 1000
many = zipped([("a/%d" % i, b"") for i in range(1001)])
check("a zip with too many files is given up", result(lambda: mod.from_archive(many, "a.zip", "x.c", md5(b"x"))) == "too_large")
mod.MAX_UNPACKED = 1 << 20
try:
    mod.from_archive(tgz([("a/big", b"\0" * (2 << 20)), ("a/x.c", b"x")]), "a.tar.gz", "x.c", md5(b"x"))
    result = "read"
except mod.OriginError as err:
    result = err.code
check("an archive that expands over the limit is given up", result == "too_large", result)
PY
mr_report < <(python3 -I "$WORK/origin.py" "$ROOT_DIR" "$WORK" 2>"$WORK/origin.err" || echo "no|the original fetch checks stopped early|$(tail -3 "$WORK/origin.err" | tr '\n' ' ')")

# A failed count: remembered only when the script itself refused, never run
# twice at once, and never replaced after an apply by the numbers from before it.
mkdir -p "$WORK/counts/c_1.0"
cp "$MD/md_1.0_vendored_raw.json" "$WORK/counts/c_1.0/c_1.0_vendored_raw.json"
if SBOM_OUTPUT_DIR="$WORK/counts" python3 -I - "$ROOT_DIR" 2>"$WORK/counts.log" <<'PY'
import os, sys, threading, time
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
run = os.path.join(os.environ["SBOM_OUTPUT_DIR"], "c_1.0")
raw = os.path.join(run, "c_1.0_vendored_raw.json")
review = server._match_review()
real, calls = review.count_matches, []

def slow(*a, **k):
    calls.append(1)
    time.sleep(0.2)
    return real(*a, **k)

def broken(*a, **k):
    raise OSError("busy")

review.count_matches = broken
assert server.match_counts(raw) is None and raw not in server._MATCH_COUNTS_CACHE
review.count_matches = slow
got = []
threads = [threading.Thread(target=lambda: got.append(server.match_counts(raw))) for _ in range(4)]
[t.start() for t in threads]
[t.join() for t in threads]
assert len(calls) == 1 and all(g and g["decide"] == 1 for g in got), (calls, got)

review.count_matches = broken
kept = os.path.join(run, "c_1.0_match_counts.json")
assert server.keep_match_counts(raw, raw, kept, kept + ".tmp") is None
assert server.applied_match_counts("c_1.0", raw) == (True, None)
review.count_matches = real
assert server.applied_match_counts("c_1.0", raw) == (True, None)
PY
then pass "a failed count is retried, run once at a time, and never shown as the numbers from before an apply"
else fail "match count failure handling" "$(tail -5 "$WORK/counts.log")"; fi

# A scan with more components than /scan carries: file entries come first in such
# an SBOM, and the packages must not be the ones left out.
mkdir -p "$OUT/many_1.0"
python3 - "$OUT/many_1.0" <<'PY'
import json, sys
files = [{"type": "file", "name": "/usr/share/f%d" % i} for i in range(2500)]
libs = [{"type": "library", "name": "lib%d" % i, "version": "1.0", "purl": "pkg:deb/debian/lib%d@1.0" % i} for i in range(2100)]
last = [{"type": "library", "name": "openssl", "version": "3.0.0", "purl": "pkg:deb/debian/openssl@3.0.0"},
        {"type": "application", "name": "telcod", "version": "3.2.1",
         "properties": [{"name": "bomlens:declared", "value": "true"}, {"name": "bomlens:origin", "value": "first-party"}]}]
json.dump({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": files + libs + last},
          open(sys.argv[1] + "/many_1.0_bom.json", "w"))
json.dump({"Results": [{"Vulnerabilities": [{"VulnerabilityID": "CVE-2024-1", "PkgName": "openssl", "InstalledVersion": "3.0.0",
    "PkgIdentifier": {"PURL": "pkg:deb/debian/openssl@3.0.0"}, "Severity": "HIGH"}]}]},
          open(sys.argv[1] + "/many_1.0_security.json", "w"))
PY
many=$(curl -fsS "$BASE/scan?id=many_1.0" 2>/dev/null | python3 -c "
import json, sys
s = json.load(sys.stdin)['sbom']; r = s['componentList']
print(s['components'], s['componentRows'], s['fileEntries'], len(r), s['truncated'], sum(c['type'] == 'file' for c in r), sorted(c['name'] for c in r[:2]))" 2>&1)
[ "$many" = "2102 4602 2500 2000 True 0 ['openssl', 'telcod']" ] \
    && pass "a cut component list holds no file while a package is left out, starts with the vulnerable and declared ones, and the count leaves the 2500 files out (2102 components, 4602 rows)" \
    || fail "cut component list" "$many"
many=$(curl -fsS "$BASE/components?id=many_1.0" 2>/dev/null | python3 -c "
import json, sys
s = json.load(sys.stdin); r = s['componentList']
print(s['components'], s['componentRows'], len(r), s['truncated'], sum(c['type'] == 'file' for c in r), sorted(c['name'] for c in r[:2]), r[-1]['type'])" 2>&1)
[ "$many" = "2102 4602 4602 False 2500 ['openssl', 'telcod'] file" ] \
    && pass "GET /components returns every component" || fail "GET /components" "$many"
many=$(python3 - "$BASE" <<'PY' 2>&1
import json, sys, urllib.request
get = lambda path: json.load(urllib.request.urlopen(sys.argv[1] + path))
short, full = get("/scan?id=many_1.0")["sbom"]["componentList"], get("/components?id=many_1.0")["componentList"]
print(short == full[:2000], [c["name"] for c in short[:4]])
PY
)
[ "$many" = "True ['openssl', 'telcod', 'lib0', 'lib1']" ] \
    && pass "the cut list is the start of the whole one, row by row" || fail "order of the two lists" "$many"
[ "$(curl -s -o /dev/null -w '%{http_code}' "$BASE/components?id=../etc") $(curl -s -o /dev/null -w '%{http_code}' "$BASE/components?id=none_9.9")" = "400 404" ] \
    && pass "GET /components refuses a bad id and an unknown scan" || fail "GET /components errors"

# A long list with entries no component can be: what is counted, listed and
# called truncated is the same set, whatever the malformed entry is.
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" "$OUT" 2>"$WORK/malformed.log" <<'PY'
import json, os, sys
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
libs = [{"type": "library", "name": "lib%d" % i, "version": "1.0"} for i in range(2000)]
def scan(name, extra):
    os.makedirs(os.path.join(sys.argv[2], name), exist_ok=True)
    path = os.path.join(sys.argv[2], name, name + "_bom.json")
    json.dump({"bomFormat": "CycloneDX", "components": libs + extra}, open(path, "w"))
    s, row = server.sbom_summary(name), next(x for x in server.list_scans() if x["id"] == name)
    return s["components"], len(s["componentList"]), s["truncated"], row["components"]
for bad in (42, "x", None, [], True):
    assert scan("odd_1.0", [bad]) == (2000, 2000, False, 2000), bad
for bad in ({"name": "x", "properties": [{"name": [], "value": "true"}]}, {"name": "x", "properties": [{"name": "bomlens:eol", "value": {}}]},
            {"name": 7, "version": [], "purl": {}, "type": ["file"], "bom-ref": {}, "licenses": [{"license": {"id": []}}]}):
    assert scan("odd_1.0", [bad]) == (2001, 2000, True, 2001), bad
PY
then pass "malformed components are not counted, listed or called truncated, and stop nothing"
else fail "malformed components in a long list" "$(tail -3 "$WORK/malformed.log")"; fi
rm -rf "$OUT/odd_1.0"

# The whole list is built once per state of the files it comes from, also when
# requests for it come together. Two scans are kept, up to a number of bytes, and
# the list of one scan does not wait for that of another.
if SBOM_OUTPUT_DIR="$OUT" python3 - "$ROOT_DIR" "$OUT" 2>"$WORK/allcomp.log" <<'PY'
import json, os, sys, threading
sys.path.insert(0, os.path.join(sys.argv[1], "docker", "web"))
import server
def write(name, n):
    os.makedirs(os.path.join(sys.argv[2], name), exist_ok=True)
    json.dump({"bomFormat": "CycloneDX", "components": [{"type": "library", "name": "l%d" % i} for i in range(n)]},
              open(os.path.join(sys.argv[2], name, name + "_bom.json"), "w"))
built, real = [], server.sbom_summary
server.sbom_summary = lambda run_id, *a: built.append(run_id) or real(run_id, *a)
for name in ("la_1.0", "lb_1.0", "lc_1.0"):
    write(name, 3)
threads = [threading.Thread(target=server.all_components, args=("la_1.0",)) for _ in range(6)]
[t.start() for t in threads]; [t.join() for t in threads]
assert built == ["la_1.0"], built
write("la_1.0", 44)
assert json.loads(server.all_components("la_1.0"))["components"] == 44
json.dump({"Results": [{"Vulnerabilities": [{"VulnerabilityID": "CVE-1", "PkgName": "l1", "Severity": "HIGH"}]}]},
          open(os.path.join(sys.argv[2], "la_1.0", "la_1.0_security.json"), "w"))
assert b'"vulnCount": 1' in server.all_components("la_1.0")
server.all_components("lb_1.0"); server.all_components("lc_1.0")
assert list(server._ALL_COMPONENTS) == ["lb_1.0", "lc_1.0"], list(server._ALL_COMPONENTS)
# Another file of the same size and time in the SBOM's place.
path = os.path.join(sys.argv[2], "lb_1.0", "lb_1.0_bom.json")
st, text = os.stat(path), open(path).read()
open(path + ".new", "w").write(text.replace('"l0"', '"m0"'))
os.utime(path + ".new", ns=(st.st_atime_ns, st.st_mtime_ns))
os.replace(path + ".new", path)
assert b'"m0"' in server.all_components("lb_1.0")
# Past the byte limit the older answer goes; one larger than the limit is not kept.
sizes = {n: len(server.all_components(n)) for n in ("lb_1.0", "lc_1.0")}
server._ALL_COMPONENTS_MAX_BYTES = sizes["lb_1.0"] + sizes["lc_1.0"] - 1
server._ALL_COMPONENTS.clear()
server.all_components("lb_1.0"); server.all_components("lc_1.0")
assert list(server._ALL_COMPONENTS) == ["lc_1.0"], list(server._ALL_COMPONENTS)
assert len(server.all_components("la_1.0")) > sizes["lb_1.0"] + sizes["lc_1.0"]
assert "la_1.0" not in server._ALL_COMPONENTS
# While one scan's list is being built, another's is answered.
building, go_on = threading.Event(), threading.Event()
def slow(run_id, *a):
    if run_id == "la_1.0":
        building.set()
        go_on.wait(20)
    return real(run_id, *a)
server.sbom_summary = slow
first = threading.Thread(target=server.all_components, args=("la_1.0",)); first.start()
assert building.wait(10)
other = threading.Thread(target=server.all_components, args=("lb_1.0",)); other.start()
other.join(10)
waited = other.is_alive()
go_on.set(); first.join(); other.join()
assert not waited, "one scan's list waits for another's"
for n in range(100):
    assert server.all_components("none%d_1.0" % n) is None
assert not server._MATCH_LOCKS, len(server._MATCH_LOCKS)
PY
then pass "the whole list is built once until its files change or are replaced, two are kept within the byte limit, scans do not wait for each other, and no lock stays behind"
else fail "whole component list reuse" "$(tail -3 "$WORK/allcomp.log")"; fi
rm -rf "$OUT/la_1.0" "$OUT/lb_1.0" "$OUT/lc_1.0"

echo "== purl join key (_norm_purl): case rules follow the purl type =="
NP=$(SERVER="$SERVER" python3 - <<'PY'
import importlib.util, os
s = importlib.util.spec_from_file_location("srv_purl", os.environ["SERVER"])
m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
k = m._norm_purl
assert k("") == "" and k(None) == ""
assert k("pkg:golang/github.com/BurntSushi/toml@v1.3.2") == k("pkg:golang/github.com/burntsushi/toml@v1.3.2"), "golang (Trivy lowercases)"
assert k("pkg:rpm/Fedora/Foo@1") == k("pkg:rpm/fedora/Foo@1") and k("pkg:rpm/fedora/Foo@1") != k("pkg:rpm/fedora/foo@1"), "rpm"
assert k("pkg:generic/Tool@1") != k("pkg:generic/tool@1"), "generic merged"
assert k("pkg:maven/Org.Acme/Core@1") != k("pkg:maven/org.acme/core@1"), "maven merged"
assert k("pkg:pypi/Django@4.2") == k("pkg:pypi/django@4.2"), "pypi case"
assert k("pkg:pypi/Foo_Bar.baz@1") == k("pkg:pypi/foo-bar-baz@1"), "pypi separators"
assert k("pkg:nuget/Newtonsoft.Json@13.0.1") == k("pkg:nuget/newtonsoft.json@13.0.1"), "nuget case"
assert k("pkg:npm/foo@1.0.0-RC1") == k("pkg:npm/foo@1.0.0-rc1"), "version case"
# A verdict saved before the type rules holds a fully lower-case purl and still matches.
m._load_vex_verdicts = lambda rid: [
    {"cve": "CVE-1", "purl": "pkg:maven/org.acme/core@1", "state": "affected"},
    {"cve": "CVE-2", "purl": "pkg:maven/Org.Acme/Core@1", "state": "fixed"}]
by_purl, _ = m._vex_verdict_index("x")
row = k("pkg:maven/Org.Acme/Core@1")
assert m._verdict_for_purl(by_purl, row, "CVE-1")["state"] == "affected", "legacy verdict"
assert m._verdict_for_purl(by_purl, row, "CVE-2")["state"] == "fixed"
assert m._verdict_for_purl(by_purl, "pkg:maven/org.acme/core@1", "CVE-2") is None, "new verdict merged by legacy key"
# The module cannot be loaded: the old all-lower-case key, no crash, tried once.
m.LIB_DIR = "/no/such/lib"; m._PURL_MATCH = None; m._PURL_MATCH_FAILED = False
assert m._norm_purl("pkg:Maven/Org.Acme/Core@1?x=1") == "pkg:maven/org.acme/core@1", m._norm_purl("pkg:Maven/Org.Acme/Core@1")
assert m._PURL_MATCH_FAILED is True and m._norm_purl("pkg:npm/Foo@1") == "pkg:npm/foo@1"
assert k("pkg:npm/foo@1.0?Arch=x86#sub") == k("pkg:npm/foo@1.0?arch=x86"), "qualifier key case"
assert k("PKG:NPM/foo@1.0") == "pkg:npm/foo@1.0", "type case"
print("ok")
PY
)
[ "$NP" = "ok" ] && pass "_norm_purl keeps maven, generic and rpm name case; golang, pypi, nuget, the type and the version are case-insensitive; old verdicts and a missing module still work" \
    || fail "_norm_purl case rules" "$NP"

echo "== build broker: the web UI checks every request and puts the build together itself =="
# BuildBroker (server.py) against a stub docker: request files as a
# compromised scan container could write them, the answers, and the docker
# commands the server runs (one argument per line, a blank line between).
BB="$(mktemp -d)"; mkdir -p "$BB/bin" "$BB/broker" "$BB/tools" "$BB/state" "$BB/out" "$BB/outside"
cat > "$BB/bin/docker" <<'STUB'
#!/bin/bash
d="$BB_DIR"; printf '%s\n' "$@" >> "$d/argv"; echo >> "$d/argv"
case "$1" in
  run)
    if [ "$2" = --rm ]; then printf 'Filesystem 1M-blocks Used Available Capacity Mounted\nx 100 1 4321 1%% /\n'; exit 0; fi
    prev=""; name=""; for a in "$@"; do [ "$prev" = --cidfile ] && echo cid123 > "$a"; [ "$prev" = --name ] && name="$a"; prev="$a"; done
    # BB_HANG: the container is created after BB_CREATE_DELAY seconds (an
    # image being pulled) and runs until it is stopped or removed.
    if [ -n "${BB_HANG:-}" ]; then
      sleep "${BB_CREATE_DELAY:-0}"; : > "$d/created-$name"
      while [ ! -f "$d/removed-$name" ]; do sleep 0.05; done
      exit 137
    fi
    echo "[build-prep] stage 1 ran"
    [ -z "${BB_SEE_OWNER:-}" ] || cat "$BB_SEE_OWNER" > "$d/owner-during" 2>/dev/null
    bom="${*: -2:1}"; echo '{"bomFormat":"CycloneDX"}' > "$d/out/${bom##*/}"
    exit "${BB_RC:-0}" ;;
  inspect) echo "${BB_OOM:-false}"; exit 0 ;;
  image)
    case "$2" in
      ls) echo "probe:1"; exit 0 ;;
      inspect) case " ${BB_PRESENT:-} " in *" ${*: -1} "*) exit 0 ;; esac; exit 1 ;;
    esac ;;
  info) echo 8589934592; exit 0 ;;
  pull) [ -z "${BB_PULL_SLEEP:-}" ] || sleep "$BB_PULL_SLEEP"; echo "pulling ${*: -1}"; exit 0 ;;
  rm|stop) n="${*: -1}"; [ -f "$d/created-$n" ] || exit 1; [ "$1" = rm ] || : > "$d/stopped-$n"; : > "$d/removed-$n"; exit 0 ;;
  container) [ -f "$d/created-${*: -1}" ]; exit $? ;;
esac
exit 0
STUB
chmod +x "$BB/bin/docker"
echo secret > "$BB/outside/target"
BBR=$(BB_DIR="$BB" PATH="$BB/bin:$PATH" python3 -I - "$ROOT_DIR" "$BB" <<'PY' 2>&1
import hashlib, json, os, subprocess, sys, time
root, bb = sys.argv[1], sys.argv[2]
sys.path.insert(0, os.path.join(root, "docker", "web"))
import server

broker = os.path.join(bb, "broker")
logs = []
def out(ok, name, detail=""):
    print(("PASS " if ok else "FAIL ") + name + ((" :: " + str(detail)) if not ok and detail else ""))

key = hashlib.sha256(b"/h/proj").hexdigest()
env = dict(os.environ, PROJECT_NAME="p", PROJECT_VERSION="1", FETCH_LICENSE="false",
           BOMLENS_BUILD_BROKER="/should/not/pass", GOPROXY="https://proxy.example")
env.pop("CDXGEN_JAVA_IMAGE", None); env.pop("SBOM_PULL", None); env.pop("REACHABILITY", None)
def ctx(**kw):
    base = dict(broker_dir=broker, env=env, src="/work/src", out_dir="/work/out",
                mounts=["--mount", "type=bind,source=/h/proj,target=/work/src",
                        "--mount", "type=bind,source=/h/out,target=/work/out"],
                tools_dir=os.path.join(bb, "tools"), tools_source="/h/tools",
                guard_state=os.path.join(bb, "state"), guard_source="/h/state", guard_key=key,
                guard_prepared="done", source_root_host="/h/proj",
                labels={"owner": "o1", "run": "r1", "scan": "a" * 32})
    base.update(kw)
    return server.BrokerContext(**base)
b = server.BuildBroker(ctx(), logs.append)
tag = server._source_detect_default("CDXGEN_TAG")
NODE = "ghcr.io/cdxgen/cdxgen-alpine-node24:" + tag
J25 = "ghcr.io/cdxgen/cdxgen-temurin-java25:" + tag
seq = [0]
def req(obj=None, raw=None, n=None):
    if n is None:
        seq[0] += 1; n = seq[0]
    with open(os.path.join(broker, "req-%d.json" % n), "wb") as f:
        f.write(raw if raw is not None else json.dumps(obj).encode())
    return n
def answer(n):
    p = os.path.join(broker, "resp-%d.json" % n)
    if not os.path.exists(p):
        return None
    with open(p) as f:
        a = json.load(f)
    os.unlink(p)
    return a
def argv_runs():
    try:
        with open(os.path.join(bb, "argv")) as f:
            return [r.strip("\n").split("\n") for r in f.read().split("\n\n") if r.strip()]
    except OSError:
        return []
def reset():
    try: os.unlink(os.path.join(bb, "argv"))
    except OSError: pass
def handle():
    reset(); del logs[:]; b.handle_pending()

# The allowlist is what img_for_lang can return, for each setting the
# operator can change.
for extra in ({}, {"CDXGEN_IMAGE_PREFIX": "registry.example/mirror/cdxgen"}, {"CDXGEN_TAG": "9.9.9"},
              {"CDXGEN_JAVA_IMAGE": "ghcr.io/cdxgen/custom-java:1"}, {"CDXGEN_ALLINONE": "registry.example/aio:2"},
              {"CDXGEN_JAVA_IMAGE": "bad image;rm"}):
    e = dict(env); e.update(extra)
    sh = subprocess.run(["bash", "-c", '. "$1"; for l in rust go ruby python node php dotnet swift mixed unknown java; do img_for_lang "$l" /nonexistent; done; '
                         'for j in $CDXGEN_JAVA_JDKS; do echo "${CDXGEN_IMAGE_PREFIX}$(_java_image_name "$j"):$CDXGEN_TAG"; done',
                         "_", os.path.join(root, "docker", "lib", "source-detect.sh")],
                        env=e, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout.decode().split()
    allow, pull, _a = server.build_image_allowlist(e)
    want_pull = set() if extra.get("CDXGEN_JAVA_IMAGE", "").startswith("ghcr") else None
    ok = set(sh) == allow and (want_pull is None or pull == want_pull) and (pull <= allow)
    out(ok, "the allowlist is exactly what img_for_lang can pick (%s)" % (", ".join(extra) or "defaults"), (sorted(set(sh) ^ allow), pull))

# Queries.
b.ctx.env["BB_PRESENT"] = NODE
n1 = req({"op": "image-present", "image": NODE}); n2 = req({"op": "image-present", "image": J25}); n3 = req({"op": "engine-info"})
handle()
a1, a2, a3 = answer(n1), answer(n2), answer(n3)
out(a1 == {"ok": True, "present": True} and a2 == {"ok": True, "present": False}, "image-present answers from docker image inspect", (a1, a2))
out(a3 == {"ok": True, "memBytes": 8589934592, "freeMb": 4321}, "engine-info answers the engine's memory and free disk space only", a3)
out(not os.listdir(broker), "request files are removed once read, and the answers once taken", os.listdir(broker))

# Every field is checked: an image outside the list, a field the operation
# does not take (a mount, a path, the environment, a script, docker flags),
# a wrong type, an unknown operation, a CycloneDX version or --reachability
# that the scan did not ask for.
bad = [
    ("an image outside the list", {"op": "image-present", "image": "alpine:3"}),
    ("an image that is a docker flag", {"op": "build", "image": "--privileged", "spec": "1.6", "reachability": False}),
    ("an Android image under another prefix", {"op": "build", "image": "evil/bomlens-android-sdk34:latest", "spec": "1.6", "reachability": False}),
    ("a mount", {"op": "build", "image": NODE, "spec": "1.6", "reachability": False, "mounts": ["/:/host"]}),
    ("a path", {"op": "build", "image": NODE, "spec": "1.6", "reachability": False, "src": "/etc"}),
    ("an environment", {"op": "build", "image": NODE, "spec": "1.6", "reachability": False, "env": {"LD_PRELOAD": "/x"}}),
    ("a script", {"op": "build", "image": NODE, "spec": "1.6", "reachability": False, "script": "rm -rf /"}),
    ("docker arguments", {"op": "build", "image": NODE, "spec": "1.6", "reachability": False, "args": ["--privileged"]}),
    ("a missing field", {"op": "build", "image": NODE, "spec": "1.6"}),
    ("a string for a flag", {"op": "build", "image": NODE, "spec": "1.6", "reachability": "false"}),
    ("a number for an image", {"op": "image-present", "image": 7}),
    ("a control character", {"op": "image-present", "image": NODE + "\n"}),
    ("an unknown CycloneDX version", {"op": "build", "image": NODE, "spec": "1.5", "reachability": False}),
    ("--reachability the scan did not ask for", {"op": "build", "image": NODE, "spec": "1.6", "reachability": True}),
    ("an unknown operation", {"op": "exec", "image": NODE}),
    ("a field on engine-info", {"op": "engine-info", "probe": NODE}),
    ("a pull of an image no rerun uses", {"op": "pull", "image": NODE}),
]
for why, obj in bad:
    n = req(obj); handle(); a = answer(n)
    out(a is not None and a.get("ok") is False and not argv_runs() and any("refused request %d" % n in l for l in logs),
        "a request with %s is refused with the reason and runs nothing" % why, (a, argv_runs()))
for why, raw in (("two values for one key", b'{"op":"engine-info","op":"engine-info"}'),
                 ("a JSON list", b'[{"op":"engine-info"}]'), ("text that is not JSON", b"op=engine-info"),
                 ("bytes that are not UTF-8", b'{"op":"\xff"}')):
    n = req(raw=raw); handle(); a = answer(n)
    out(a is not None and a.get("ok") is False and not argv_runs(), "a request with %s is refused" % why, a)

# The file itself: oversized, a link, a FIFO, a file with two names.
n = req(raw=b'{"op":"engine-info","x":"' + b"a" * (64 * 1024) + b'"}'); handle(); a = answer(n)
out(a == {"ok": False, "error": "the request is larger than 64 KiB"} and not argv_runs(), "an oversized request is refused unread", a)
seq[0] += 1; n = seq[0]
os.symlink(os.path.join(bb, "outside", "target"), os.path.join(broker, "req-%d.json" % n)); handle(); a = answer(n)
out(a == {"ok": False, "error": "the request is a link"} and open(os.path.join(bb, "outside", "target")).read() == "secret\n",
    "a request that is a link is refused, and what it points to is neither read nor removed", a)
seq[0] += 1; n = seq[0]
os.mkfifo(os.path.join(broker, "req-%d.json" % n)); handle(); a = answer(n)
out(a == {"ok": False, "error": "the request is not a regular file"}, "a request that is a FIFO is refused without waiting on it", a)
seq[0] += 1; n = seq[0]
with open(os.path.join(bb, "outside", "two"), "w") as f: f.write('{"op":"engine-info"}')
os.link(os.path.join(bb, "outside", "two"), os.path.join(broker, "req-%d.json" % n)); handle(); a = answer(n)
out(a == {"ok": False, "error": "the request has more than one name"} and os.path.exists(os.path.join(bb, "outside", "two")),
    "a request with a second name (a hard link) is refused", a)

# Replays: a number used before, or one below the last, is refused.
n = req({"op": "engine-info"}); handle(); answer(n)
req({"op": "engine-info"}, n=n); handle(); a = answer(n)
out(a is not None and a.get("error") == "request number %d was used before" % n and not argv_runs(), "a replayed request number is refused", a)
req({"op": "engine-info"}, n=2); handle(); a = answer(2)
out(a is not None and a.get("ok") is False and not argv_runs(), "a request number below the last one is refused", a)

# The answer and the output file are made by the server only: one already
# there (a file or a link) stops the request, and nothing is written over it
# or through it.
seq[0] += 1; n = seq[0]
with open(os.path.join(broker, "resp-%d.json" % n), "w") as f: f.write('{"ok":true,"present":true}')
req({"op": "image-present", "image": NODE}, n=n); handle()
out(open(os.path.join(broker, "resp-%d.json" % n)).read() == '{"ok":true,"present":true}' and not argv_runs(),
    "an answer file made before the request is not run for and not written over", argv_runs())
os.unlink(os.path.join(broker, "resp-%d.json" % n))
seq[0] += 1; n = seq[0]
os.symlink(os.path.join(bb, "outside", "target"), os.path.join(broker, "resp-%d.json" % n))
req({"op": "image-present", "image": NODE}, n=n); handle()
out(open(os.path.join(bb, "outside", "target")).read() == "secret\n" and os.path.islink(os.path.join(broker, "resp-%d.json" % n)) and not argv_runs(),
    "an answer name that is a link is not written through", argv_runs())
os.unlink(os.path.join(broker, "resp-%d.json" % n))
seq[0] += 1; n = seq[0]
os.symlink(os.path.join(bb, "outside", "target"), os.path.join(broker, "log-%d.txt" % n))
req({"op": "pull", "image": J25}, n=n); handle()
out(open(os.path.join(bb, "outside", "target")).read() == "secret\n" and not argv_runs() and b.counts["pull"] == 0,
    "an output file name that is a link stops the pull, and is not written through", (argv_runs(), b.counts))
os.unlink(os.path.join(broker, "log-%d.txt" % n))

# A pull: only the Java rerun images, once, and not with SBOM_PULL=never.
n = req({"op": "pull", "image": J25}); handle(); a = answer(n)
log = os.path.join(broker, "log-%d.txt" % n)
out(a == {"ok": True, "pulled": True} and argv_runs() == [["pull", J25]] and open(log).read() == "pulling %s\n" % J25,
    "a pull of a Java rerun image runs docker pull, with its output in the output file", (a, argv_runs()))
os.unlink(log)
n = req({"op": "pull", "image": J25}); handle(); a = answer(n)
out(a is not None and a.get("error") == "more than 1 pull requests in one scan" and not argv_runs(), "a second pull in one scan is refused", a)
bn = server.BuildBroker(ctx(env=dict(env, SBOM_PULL="never")), logs.append)
with open(os.path.join(broker, "req-1.json"), "w") as f: json.dump({"op": "pull", "image": J25}, f)
reset(); bn.handle_pending(); a = answer(1); bn.close()
out(a is not None and a.get("error") == "pulls are off (SBOM_PULL=never)" and not argv_runs(), "a pull is refused with SBOM_PULL=never", a)

# A build: the server's folders, environment, user, script and labels; the
# request only picks the image, the CycloneDX version and --reachability.
b.ctx.env["BB_SEE_OWNER"] = os.path.join(bb, "state", key, "owner")
n = req({"op": "build", "image": NODE, "spec": "1.7", "reachability": False}); handle(); a = answer(n)
runs = argv_runs()
run = next((r for r in runs if r[0] == "run"), [])
name = run[run.index("--name") + 1] if "--name" in run else ""
def flags(r, f):
    return [r[i + 1] for i, x in enumerate(r[:-1]) if x == f]
envs = flags(run, "-e"); mounts = flags(run, "--mount")
prep = open(os.path.join(bb, "tools", "prep.sh")).read()
lib = open(os.path.join(root, "docker", "lib", "build-prep.sh")).read()
checks = [
    a == {"ok": True, "rc": 0, "oomKilled": False, "reachabilityNonce": ""},
    run[:3] == ["run", "-u", "0:0"] and run[-7:] == ["--entrypoint", "sh", NODE, "/bomlens-tools/prep.sh", "/work/src", "/work/out/" + server.BROKER_BOM_NAME, "1.7"],
    mounts == ["type=bind,source=/h/proj,target=/work/src", "type=bind,source=/h/out,target=/work/out",
               'type=bind,"source=/h/tools","target=/bomlens-tools",readonly',
               'type=bind,"source=/h/state/%s/snap","target=/bomlens-state/%s"' % (key, key)],
    not any(x in ("--volumes-from", "--privileged", "-v", "--volume", "--network", "--pid", "--cap-add", "--device", "--security-opt", "--env-file") for x in run),
    not any("docker.sock" in x for x in run),
    flags(run, "--label") == ["bomlens.owner=o1", "bomlens.run=r1", "bomlens.scan=" + "a" * 32],
    "FETCH_LICENSE=false" in envs and "PROJECT_NAME=p" in envs and "GOPROXY" in envs and "BOMLENS_GUARD_ID=" + key in envs,
    not any(e.startswith(server.BUILD_BROKER_ENV) for e in envs),
    "BOMLENS_PYTHON_VENV_READER=/bomlens-tools/prep-venv.py" in envs and "BOMLENS_CONDA_READER=/bomlens-tools/prep-conda.py" in envs,
    prep == server._MOUNT_CHECK_SH + "\n" + lib,
    server._BROKER_NAME_RE.fullmatch(name) is not None,
    open(os.path.join(bb, "owner-during")).read() == name + "\n",
    not os.path.exists(os.path.join(bb, "state", key)),
    ["rm", "-f", "cid123"] in runs,
    open(os.path.join(broker, "log-%d.txt" % n)).read() == "[build-prep] stage 1 ran\n",
    os.path.exists(os.path.join(bb, "out", server.BROKER_BOM_NAME)),
]
out(all(checks), "a build runs the server's docker run: its mounts, environment, labels and build-prep.sh, the record naming the build while it runs",
    ([i for i, c in enumerate(checks) if not c], run))
os.unlink(os.path.join(broker, "log-%d.txt" % n))
# The rerun's build: exit code and the engine's own OOMKilled flag.
b.ctx.env["BB_RC"] = "137"; b.ctx.env["BB_OOM"] = "true"
n = req({"op": "build", "image": J25, "spec": "1.6", "reachability": False}); handle(); a = answer(n)
out(a == {"ok": True, "rc": 137, "oomKilled": True, "reachabilityNonce": ""} and ["inspect", "-f", "{{.State.OOMKilled}}", "cid123"] in argv_runs(),
    "a failed build answers its exit code and docker inspect's OOMKilled flag", a)
os.unlink(os.path.join(broker, "log-%d.txt" % n))
n = req({"op": "build", "image": NODE, "spec": "1.6", "reachability": False}); handle(); a = answer(n)
out(a is not None and a.get("error") == "more than 2 build requests in one scan" and not argv_runs(), "a third build in one scan is refused", a)
b.close()

# Left: no record when the earlier cleanup did not finish; the Android image
# of the configured prefix; a snapshot left by the build keeps the record.
bl = server.BuildBroker(ctx(guard_prepared="left", env=dict(env, ANDROID_IMAGE_PREFIX="my/sdk")), logs.append)
with open(os.path.join(broker, "req-1.json"), "w") as f: json.dump({"op": "build", "image": "my/sdk34:latest", "spec": "1.6", "reachability": False}, f)
reset(); bl.handle_pending(); a = answer(1); bl.close()
run = next((r for r in argv_runs() if r[0] == "run"), [])
out(a is not None and a.get("rc") == 0 and not any(x.startswith("BOMLENS_GUARD_ID") for x in run) and not any("/bomlens-state/" in x for x in run),
    "with the earlier cleanup unfinished (left) the build gets no record; an Android image of the configured prefix is allowed", run)
os.unlink(os.path.join(broker, "log-1.txt"))

# Per-scan counts: past 50 queries each is refused; past 64 requests the
# files are removed unread.
bq = server.BuildBroker(ctx(), logs.append)
for i in range(1, 53):
    with open(os.path.join(broker, "req-%d.json" % i), "w") as f: json.dump({"op": "engine-info"}, f)
reset(); del logs[:]; bq.handle_pending()
a50, a51 = answer(50), answer(51)
for i in range(1, 53): answer(i)
out(a50 is not None and a50.get("ok") is True and a51 is not None and a51.get("error") == "more than 50 query requests in one scan",
    "a scan gets 50 queries; the 51st is refused", (a50, a51))
for i in range(53, 70):
    with open(os.path.join(broker, "req-%d.json" % i), "w") as f: json.dump({"op": "engine-info"}, f)
bq.handle_pending()
left = sorted(os.listdir(broker))
out(answer(64) is not None and answer(65) is None and not any(x.startswith("req-") for x in left)
    and sum("more than 64 requests" in l for l in logs) == 1,
    "past 64 requests in one scan the rest are removed unread, with one warning", left)
bq.close()
# Errors never leave a request unanswered: a docker command that times out
# after the build (the inspect, the removal) still gives the build's exit
# code; one before it (the environment names) answers an error.
def fresh(**kw):
    for f in os.listdir(broker):
        p = os.path.join(broker, f)
        if os.path.isdir(p) and not os.path.islink(p):
            os.rmdir(p)
        else:
            os.unlink(p)
    c = server.BuildBroker(ctx(**kw), logs.append)
    c.ctx.env.pop("BB_RC", None)
    return c
def put(n, obj):
    with open(os.path.join(broker, "req-%d.json" % n), "w") as f:
        json.dump(obj, f)
BUILD = {"op": "build", "image": NODE, "spec": "1.6", "reachability": False}
def timeout_on(c, word):
    real = c._docker
    def fake(args, timeout=120, **kw):
        if args[0] == word:
            raise subprocess.TimeoutExpired(args, timeout)
        return real(args, timeout=timeout, **kw)
    c._docker = fake
for word, rc in (("rm", "0"), ("inspect", "1")):
    c = fresh(); c.ctx.env["BB_RC"] = rc; timeout_on(c, word)
    put(1, BUILD); reset(); c.handle_pending(); a = answer(1); c.close()
    out(a is not None and a.get("ok") is True and a.get("rc") == int(rc), "a build whose docker %s times out is still answered with its exit code" % word, a)
c = fresh()
def slow_names():
    raise subprocess.TimeoutExpired(["bash"], 60)
c._prep_env_names = slow_names
put(1, BUILD); put(2, {"op": "engine-info"}); reset(); del logs[:]; c.handle_pending(); a1, a2 = answer(1), answer(2); c.close()
out(a1 == {"ok": False, "error": "the operation could not be run (TimeoutExpired)"} and a2 is not None and a2.get("ok") is True
    and not any(r[0] == "run" and "-u" in r for r in argv_runs()) and not os.path.exists(os.path.join(bb, "state", key)),
    "a build whose environment names time out is answered with the error, runs nothing, leaves no record, and the next request is answered", (a1, a2))
# An answer that cannot be written is logged and the next request answered.
c = fresh()
real_respond = c._respond
def bad_respond(n, obj):
    if n == 1:
        raise IsADirectoryError("resp")
    return real_respond(n, obj)
c._respond = bad_respond
put(1, {"op": "engine-info"}); put(2, {"op": "engine-info"}); del logs[:]; c.handle_pending(); a2 = answer(2); c.close()
out(answer(1) is None and a2 is not None and a2.get("ok") is True and any("the answer to request 1 could not be written (IsADirectoryError)" in l for l in logs),
    "an answer that cannot be written is logged and the next request is answered", logs)
# The serve thread survives an unexpected error.
import threading
c = fresh()
real_pending = c.handle_pending
calls = [0]
def flaky():
    calls[0] += 1
    if calls[0] == 1:
        raise RuntimeError("boom")
    return real_pending()
c.handle_pending = flaky
stop = threading.Event(); t = threading.Thread(target=c.serve, args=(stop, 0.05)); del logs[:]; t.start()
put(1, {"op": "engine-info"})
for _ in range(100):
    if os.path.exists(os.path.join(broker, "resp-1.json")): break
    time.sleep(0.05)
alive = t.is_alive(); stop.set(); t.join(5); a = answer(1); c.close()
out(alive and a is not None and a.get("ok") is True and any("an error while handling requests (RuntimeError); still serving." in l for l in logs),
    "the serve thread logs an unexpected error and keeps serving", (alive, a, logs))

# A cancel is never lost: at each step before docker run the build does not
# start; during docker run the container is removed, and one created after
# the first removal (an image still being pulled) is removed too.
def cancel_at(c, method):
    real = getattr(c, method)
    th = []
    def hooked(*a, **kw):
        t = threading.Thread(target=c.cancel); t.start(); th.append(t)
        for _ in range(100):
            if c.cancelled: break
            time.sleep(0.01)
        return real(*a, **kw)
    setattr(c, method, hooked)
    return th
for method in ("_hand_tools", "_guard_record", "_prep_env_names", "_open_log"):
    c = fresh(); th = cancel_at(c, method)
    put(1, BUILD); reset(); c.handle_pending(); a = answer(1)
    for t in th: t.join(10)
    c.close()
    out(a == {"ok": False, "error": "the scan was cancelled"} and not any(r[0] == "run" and "-u" in r for r in argv_runs())
        and not os.path.exists(os.path.join(bb, "state", key)) and all(not t.is_alive() for t in th),
        "a cancel during %s stops the build before docker run" % method, (a, argv_runs()))
for delay in ("0", "1"):
    c = fresh(); c.ctx.env.update(BB_HANG="1", BB_CREATE_DELAY=delay)
    put(1, BUILD); reset()
    t = threading.Thread(target=c.handle_pending); t.start()
    for _ in range(200):
        if c.proc is not None: break
        time.sleep(0.02)
    if delay == "0":
        for _ in range(200):
            if any(f.startswith("created-") for f in os.listdir(bb)): break
            time.sleep(0.02)
    c.cancel(); t.join(20); a = answer(1); c.close()
    runs = argv_runs()
    name = next((r[r.index("--name") + 1] for r in runs if r[0] == "run" and "--name" in r), "")
    stops = sum(r[:2] == ["stop", "-t"] and r[-1] == name for r in runs)
    out(not t.is_alive() and a is not None and a.get("rc") == 137 and os.path.exists(os.path.join(bb, "stopped-" + name))
        and stops >= (2 if delay == "1" else 1) and ["rm", "-f", name] in [r[:3] for r in runs],
        "a cancel %s sends docker stop with the grace once the container exists, removes it, and the build's client returns"
        % ("while docker run is running" if delay == "0" else "before the container is created"),
        (a, stops, [r[:3] for r in runs]))
    for f in os.listdir(bb):
        if f.startswith(("created-", "removed-", "stopped-")): os.unlink(os.path.join(bb, f))
    os.path.exists(os.path.join(broker, "log-1.txt")) and os.unlink(os.path.join(broker, "log-1.txt"))

# A cancel during a pull (or a query) kills it at once.
c = fresh(); c.ctx.env["BB_PULL_SLEEP"] = "30"
put(1, {"op": "pull", "image": J25}); reset()
t = threading.Thread(target=c.handle_pending); t.start()
for _ in range(200):
    if c.aux is not None: break
    time.sleep(0.02)
t0 = time.monotonic(); c.cancel(); t.join(10); took = time.monotonic() - t0; a = answer(1); c.close()
out(not t.is_alive() and took < 5 and a == {"ok": True, "pulled": False}, "a cancel during a pull kills it at once (%.1fs)" % took, (a, took))
c = fresh(); c.cancel(); put(1, {"op": "image-present", "image": NODE}); reset(); c.handle_pending(); c.close()
out(not argv_runs(), "nothing starts once the scan is cancelled", argv_runs())
for f in os.listdir(broker): os.unlink(os.path.join(broker, f))

# A folder flooded with entries is not read again; a folder named like a
# request is answered once.
c = fresh()
os.mkdir(os.path.join(broker, "req-1.json"))
del logs[:]; c.handle_pending(); a = answer(1); c.handle_pending(); c.handle_pending()
out(a == {"ok": False, "error": "the request is not a regular file"} and answer(1) is None and c.total == 1,
    "a folder named like a request is refused once and then passed over", (a, c.total))
for i in range(300):
    open(os.path.join(broker, "junk-%d" % i), "w").close()
put(2, {"op": "engine-info"}); del logs[:]
out(c.handle_pending() == 0 and c.stopped and answer(2) is None and c.handle_pending() == 0
    and sum("more than 256 files in the request folder" in l for l in logs) == 1,
    "past 256 entries the folder is not read again and the broker stops serving, with one warning", logs)
c.close()

# engine-info is measured once per scan, in a labelled container with no network.
c = fresh()
put(1, {"op": "engine-info"}); put(2, {"op": "engine-info"}); reset(); c.handle_pending(); a1, a2 = answer(1), answer(2); c.close()
dfs = [r for r in argv_runs() if r[:2] == ["run", "--rm"]]
out(a1 == a2 == {"ok": True, "memBytes": 8589934592, "freeMb": 4321} and len(dfs) == 1
    and "--network" in dfs[0] and "bomlens.run=r1" in dfs[0] and "bomlens.owner=o1" in dfs[0],
    "engine-info is measured once per scan, in a container with this scan's labels and no network", dfs)
# The extra CA bundle is handed over as a copy in the tools folder.
ca = os.path.join(bb, "outside", "ca.pem")
with open(ca, "w") as f: f.write("CA\n")
c = fresh(env=dict(env, BOMLENS_EXTRA_CA_CERTS=ca))
put(1, BUILD); reset(); c.handle_pending(); a = answer(1); c.close()
run = next((r for r in argv_runs() if r[0] == "run" and "-u" in r), [])
envs = [run[i + 1] for i, x in enumerate(run[:-1]) if x == "-e"]
out(a is not None and a.get("rc") == 0 and "BOMLENS_EXTRA_CA_CERTS=/bomlens-tools/extra-ca.pem" in envs
    and "BOMLENS_EXTRA_CA_CERTS" not in envs and open(os.path.join(bb, "tools", "extra-ca.pem")).read() == "CA\n",
    "the extra CA bundle is copied to the read-only tools folder and named there", envs)
# The CA bundle is opened once: a link to a file is followed, a FIFO is not
# waited on, and a file over 4 MiB is not copied.
os.symlink(ca, os.path.join(bb, "outside", "ca-link.pem"))
os.mkfifo(os.path.join(bb, "outside", "ca-fifo"))
with open(os.path.join(bb, "outside", "ca-big"), "wb") as f: f.write(b"x" * (4 * 1024 * 1024 + 1))
for what, path, ok in (("a link to a file", "ca-link.pem", True), ("a FIFO", "ca-fifo", False), ("a file over 4 MiB", "ca-big", False)):
    try: os.unlink(os.path.join(bb, "tools", "extra-ca.pem"))
    except OSError: pass
    c = fresh(env=dict(env, BOMLENS_EXTRA_CA_CERTS=os.path.join(bb, "outside", path)))
    put(1, BUILD); reset(); del logs[:]; c.handle_pending(); a = answer(1); c.close()
    run = next((r for r in argv_runs() if r[0] == "run" and "-u" in r), [])
    handed = "BOMLENS_EXTRA_CA_CERTS=/bomlens-tools/extra-ca.pem" in run
    out(a is not None and a.get("rc") == 0 and handed == ok and os.path.exists(os.path.join(bb, "tools", "extra-ca.pem")) == ok
        and (ok or any("could not be handed to the cdxgen container" in l for l in logs)),
        "a CA bundle that is %s is %s" % (what, "copied" if ok else "not copied, with a warning"), (a, handed, logs))
fresh().close()
# The mount checks of the folders the server gives the build run first
# (prep.sh starts with them), and the project name and version reach the
# build as run_sibling_scan hands them to the scan (_env_flag_value).
bc = server.BuildBroker(ctx(checks=[("/work/src", 11, 22, "strict"), ("/work/out", 33, 44, "warn")],
                            env=dict(env, PROJECT_NAME="p$(x)\nq", FETCH_LICENSE="")), logs.append)
argv = bc.build_argv("bomlens-sib-1-2", "/c", NODE, "1.6", None, [])
envs = flags(argv, "-e"); bc.close()
out("BOMLENS_MOUNT_CHECKS=2" in envs and "BOMLENS_MOUNT_CHECK_1=11:22:strict:/work/src" in envs
    and "BOMLENS_MOUNT_CHECK_2=33:44:warn:/work/out" in envs
    and argv.index("BOMLENS_MOUNT_CHECKS=2") < argv.index("--entrypoint"),
    "the build container checks the folders it was given before build-prep.sh runs", envs)
out("PROJECT_NAME=%s" % server._env_flag_value("p$(x)\nq") in envs and "FETCH_LICENSE=true" in envs,
    "the build gets the project name as the scan has it, and FETCH_LICENSE=true when it is empty, as source-detect.sh makes it", envs)
out(server.BrokerContext(broker, {server.BUILD_BROKER_ENV: "x"}, "/s", "/o").env == {}, "the broker never hands BOMLENS_BUILD_BROKER to the build")
PY
)
while IFS= read -r line; do
    case "$line" in
        "PASS "*) pass "broker: ${line#PASS }" ;;
        "FAIL "*) fail "broker: ${line#FAIL }" ;;
        *) [ -z "$line" ] || echo "    $line" ;;
    esac
done <<< "$BBR"
grep -q "^PASS broker never\|^PASS the broker never" <<< "$BBR" || fail "broker: the test script did not finish" "$(tail -5 <<< "$BBR")"
rm -rf "$BB"

echo "== build broker: a source scan runs in a sibling without the socket when the broker is on =="
# run_sibling_scan with broker=True against stubs: the scan container gets
# the broker folder and no socket, the build container's mounts are asked for
# with build=True, a request written while the scan runs is answered, a cancel
# reaches BuildBroker.cancel(), and every way the broker cannot be used falls
# back to the socket with the reason logged.
SB="$(mktemp -d)"; mkdir -p "$SB/state" "$SB/out/run_1" "$SB/src"
SBR=$(BOMLENS_STATE_DIR="$SB/state" SBOM_OUTPUT_DIR="$SB/out" python3 -I - "$ROOT_DIR" "$SB" <<'PY' 2>&1
import glob, json, os, sys, threading, time
root, sb = sys.argv[1], sys.argv[2]
sys.path.insert(0, os.path.join(root, "docker", "web"))
import server
def out(ok, name, detail=""):
    print(("PASS " if ok else "FAIL ") + name + ((" :: " + str(detail)) if not ok and detail else ""))

run_out = os.path.join(sb, "out", "run_1")
src = os.path.join(sb, "src")
server.SRC_DIR = src
server._self_container_id = lambda: "selfcid000000"
rows = [("bind", "", "/h/state", "/bomlens-state", True)]
server._container_mounts = lambda cid: rows
server._sibling_image_present = lambda image: True
server.refresh_sibling_image_quietly = lambda *a, **k: None
calls = []
def fake_mounts(cid, wanted, why=None, **kw):
    calls.append((list(wanted), kw))
    return server._SiblingMounts(["--mount", "m-%d" % len(calls)], [("/x", 1, 2, "strict")] if kw.get("build") else [])
server._sibling_scan_mounts = fake_mounts
labels = {"has": True}
server.image_has_build_broker = lambda image: labels["has"]
cancelled = []
_orig_cancel = server.BuildBroker.cancel
def rec_cancel(self):
    cancelled.append(True)
    return _orig_cancel(self)
server.BuildBroker.cancel = rec_cancel
seen = {}
def fake_stream(args, on_log, cancel=None, container=None, env=None, on_deepcve_progress=None):
    seen["args"] = args
    reqs = glob.glob(os.path.join(sb, "state", "broker", "run-*", "req"))
    seen["req"] = reqs
    if reqs:
        with open(os.path.join(reqs[0], "req-1.json"), "w") as f:
            json.dump({"op": "nope"}, f)
        for _ in range(50):
            if os.path.exists(os.path.join(reqs[0], "resp-1.json")):
                seen["resp"] = json.load(open(os.path.join(reqs[0], "resp-1.json")))
                break
            time.sleep(0.1)
    if seen.get("cancel_test") and cancel is not None:
        for _ in range(50):
            if cancel():
                break
            time.sleep(0.05)
        time.sleep(0.5)
    return 0
server._stream_cmd = fake_stream
env = {"PROJECT_NAME": "p", "PROJECT_VERSION": "1", "SOURCE_ROOT": src, "SOURCE_ROOT_HOST": "/h/src"}
logs = []
def run(**kw):
    del logs[:]; calls.clear(); seen.clear()
    base = dict(source_root=src, extra_env=env, own_image=True, broker=True,
                container_name="bomlens-sib-r1", scan_id="a" * 32)
    base.update(kw)
    return server.run_sibling_scan("own:img", "SOURCE", run_out, logs.append, **base)

rc = run()
a = seen.get("args", [])
def flags(r, f):
    return [r[i + 1] for i, x in enumerate(r[:-1]) if x == f]
m = flags(a, "--mount")
out(rc == 0 and "type=bind,source=/dev/null,target=/var/run/docker.sock" in m
    and "/var/run/docker.sock:/var/run/docker.sock" not in a,
    "the source scan container gets /dev/null where the socket was", a)
bm = [x for x in m if x.startswith('type=bind,"source=/h/state/broker/run-')]
out(len(bm) == 1 and bm[0].endswith('/req","target=/bomlens-broker"') and "BOMLENS_BUILD_BROKER=/bomlens-broker" in flags(a, "-e"),
    "the scan container gets its broker folder, writable, and the variable that names it", m)
scan_call = [c for c in calls if not c[1].get("build")]
build_call = [c for c in calls if c[1].get("build")]
out(scan_call and scan_call[0][1].get("guard_state") is False,
    "the scan container is not given the guard-state folder (the server starts the build)", calls)
out(build_call and build_call[0][0] == [(src, False), (run_out, False)],
    "the build container's mounts are the scanned folder and the run folder, asked for with build=True", calls)
out(seen.get("resp", {}).get("error") == "unknown operation",
    "a request written while the scan runs is answered by the serving thread", seen)
out(not os.listdir(os.path.join(sb, "state", "broker")),
    "the run's broker folder is removed when the scan ends", os.listdir(os.path.join(sb, "state", "broker")))
out(a.index("BOMLENS_BUILD_BROKER=/bomlens-broker") < a.index("own:img"), "the broker variable is a docker flag, before the image", a)
rc = run(extra_env=dict(env, DETECTION="build", SBOM_PULL="never", ANDROID_IMAGE_PREFIX="my/android",
                        ANDROID_API_DEFAULT="35"))
e = flags(seen.get("args", []), "-e")
rc2 = run(extra_env=dict(env, DETECTION="x; y", SBOM_PULL="sometimes", ANDROID_IMAGE_PREFIX="-bad", ANDROID_API_DEFAULT="3a"))
e2 = flags(seen.get("args", []), "-e")
out("DETECTION=build" in e and "SBOM_PULL=never" in e and "ANDROID_IMAGE_PREFIX" in e and "ANDROID_API_DEFAULT=35" in e
    and "DETECTION=auto" in e2 and not [x for x in e2 if x.startswith(("SBOM_PULL", "ANDROID_"))],
    "a source scan container gets the detection choice, the pull rule and the Android image settings a scan here had, each checked", (e, e2))

# A cancel while the scan runs reaches BuildBroker.cancel(), on a thread of
# its own.
flag = {"c": False}
def cancel_cb():
    return flag["c"]
seen_cancel = threading.Timer(0.3, lambda: flag.__setitem__("c", True)); seen_cancel.start()
del cancelled[:]
def run_cancel():
    del logs[:]; calls.clear(); seen.clear(); seen["cancel_test"] = True
    return server.run_sibling_scan("own:img", "SOURCE", run_out, logs.append, source_root=src, extra_env=env,
                                   own_image=True, broker=True, cancel=cancel_cb, container_name="bomlens-sib-r1")
run_cancel()
out(cancelled, "a cancel of the scan reaches BuildBroker.cancel()")

# Fallbacks: each leaves the socket and the guard-state folder, with the reason.
labels["has"] = False
rc = run(own_image=False)
a = seen.get("args", [])
out(rc == 0 and "/var/run/docker.sock:/var/run/docker.sock" in a and not any("bomlens-broker" in x for x in a)
    and any("does not carry the build broker" in l for l in logs)
    and [c for c in calls if c[1].get("guard_state")],
    "an image without the broker label gets the socket as before, with the reason", (logs, a))
labels["has"] = True
rows[:] = [("bind", "", "/h/state", "/bomlens-state", False)]
rc = run()
a = seen.get("args", [])
out(rc == 0 and "/var/run/docker.sock:/var/run/docker.sock" in a
    and any("The build broker is not used for this scan (the guard-state folder is not a writable host folder)" in l for l in logs),
    "a guard-state folder that is not writable falls back to the socket, with the reason", logs)
rows[:] = [("bind", "", "/h/state", "/bomlens-state", True)]
_fm = server._sibling_scan_mounts
server._sibling_scan_mounts = lambda cid, wanted, why=None, **kw: (why.append("the path is reached through a link") or None) if kw.get("build") else _fm(cid, wanted, why, **kw)
rc = run()
a = seen.get("args", [])
out(rc == 0 and "/var/run/docker.sock:/var/run/docker.sock" in a
    and any("could not be limited to the scanned folder (the path is reached through a link)" in l for l in logs)
    and not os.listdir(os.path.join(sb, "state", "broker")),
    "build mounts that cannot be narrowed fall back to the socket and leave no folder behind", logs)
server._sibling_scan_mounts = _fm
rc = run(broker=False)
out(rc == 0 and "/var/run/docker.sock:/var/run/docker.sock" in seen.get("args", []), "without broker=True nothing changes")

# source_broker_problem names each missing piece; isolated_scan_sibling
# routes SOURCE with the broker.
server.engine_socket_held = lambda: True
server.engine_open_to_containers = lambda: False
server.docker_cli_present = lambda: True
server._own_image_ref = lambda: "own:img"
out(server.source_broker_problem(env) is None, "source_broker_problem: nothing missing", server.source_broker_problem(env))
out("not in a folder shared" in server.source_broker_problem(dict(env, SOURCE_ROOT_HOST="")),
    "source_broker_problem: a tree not on a shared folder")
server._own_image_ref = lambda: None
out("could not be read" in (server.source_broker_problem(env) or "") and server.source_broker_problem(env, own_image=False) is None,
    "source_broker_problem: an unreadable own image matters only for the own image")
server._own_image_ref = lambda: "own:img"
server.engine_open_to_containers = lambda: True
out("plain TCP" in (server.source_broker_problem(env) or ""), "source_broker_problem: an engine over plain TCP")
server.engine_open_to_containers = lambda: False
sib, why = server.isolated_scan_sibling("SOURCE", env)
out(sib == {"image": "own:img", "own_image": True, "source_root": src, "broker": True, "broker_required": True},
    "isolated_scan_sibling routes SOURCE to the broker, which it needs", sib)
os.environ[server.SOURCE_BROKER_ENV] = "1"
on = server.source_broker_wanted()
os.environ[server.SOURCE_BROKER_ENV] = "0"
out(on and not server.source_broker_wanted(), "BOMLENS_SOURCE_BROKER=1 switches the broker on, 0 leaves it off")

# A source scan sent to a sibling only for the broker (broker_required)
# starts nothing when the broker cannot be used, and says it runs here.
labels["has"] = False
rc = run(own_image=False, broker_required=True)
out(rc == server.SIBLING_BROKER_UNAVAILABLE and "args" not in seen
    and any("it runs in this container as before" in l for l in logs),
    "without the broker label a scan that needs the broker starts no container and runs in the web UI process", (rc, logs))
labels["has"] = True
rows[:] = [("bind", "", "/h/state", "/bomlens-state", False)]
rc = run(broker_required=True)
rows[:] = [("bind", "", "/h/state", "/bomlens-state", True)]
out(rc == server.SIBLING_BROKER_UNAVAILABLE and "args" not in seen
    and any("The build broker is not used for this scan (the guard-state folder is not a writable host folder); it runs in this container as before" in l for l in logs)
    and not os.listdir(os.path.join(sb, "state", "broker")),
    "a broker that cannot be set up for a scan that needs it starts no container, leaves no folder and runs in the web UI process", logs)
hsrc = open(os.path.join(root, "docker", "web", "server.py")).read()
out("if rc == SIBLING_BROKER_UNAVAILABLE:\n" in hsrc and "                    sibling = None\n" in hsrc
    and "            if sibling is None:\n                try:\n                    proc = subprocess.Popen(\n                        [RUN_SCAN]" in hsrc,
    "the scan handler runs the scan in its own process when run_sibling_scan says the broker was not there")

# The descriptors held for the mount checks are closed however the function
# returns, here the broker-unavailable return after the signing key's mount.
_held_fd = os.open(sb, os.O_RDONLY)
_fm2 = server._sibling_file_mount
server._sibling_file_mount = lambda cid, path, why=None, **kw: server._SiblingMounts(
    ["--mount", "type=bind,source=%s,target=%s,readonly" % (path, path)], [(path, 1, 2, "strict")], [_held_fd])
os.environ["SIGN_SBOM"] = "true"; os.environ["COSIGN_KEY"] = "/keys/cosign.key"
rows[:] = [("bind", "", "/h/state", "/bomlens-state", False)]
rc = run(broker_required=True)
rows[:] = [("bind", "", "/h/state", "/bomlens-state", True)]
del os.environ["SIGN_SBOM"], os.environ["COSIGN_KEY"]
server._sibling_file_mount = _fm2
try:
    os.fstat(_held_fd); _fd_open = True
except OSError:
    _fd_open = False
out(rc == server.SIBLING_BROKER_UNAVAILABLE and not _fd_open,
    "a return before the scan container starts closes the descriptors held for the mount checks", (rc, _fd_open))
out("if rc == SIBLING_BROKER_UNAVAILABLE and disconnected[0]:\n" in hsrc
    and hsrc.index("if rc == SIBLING_BROKER_UNAVAILABLE and disconnected[0]:") < hsrc.index("elif rc == SIBLING_BROKER_UNAVAILABLE:\n                    # The build broker could not be set up"),
    "a scan cancelled while the broker was set up does not start in the web UI process")
out(server.scan_identity({"project": [' a#b!c[d"e '], "version": ["1.0"]}) == ("abcde", "1.0")
    and server.scan_identity({"project": ["x" * 300], "version": [""]}) == ("x" * 256, ""),
    "scan_identity reduces the project name and version as a scan container gets them")

# The scan container and the run's build containers carry the run folder's
# name, and the folder is touched while the scan runs, so the sweep of old
# folders never takes a live one.
rc = run()
a = seen.get("args", [])
run_name = os.path.basename(os.path.dirname(seen["req"][0])) if seen.get("req") else None
out(run_name and "bomlens.broker=%s" % run_name in flags(a, "--label"),
    "the scan container carries its run folder's name as a label", (run_name, flags(a, "--label")))
ctx = server.BrokerContext(os.path.join(sb, "src"), {}, src, run_out, tools_source="/h/tools",
                           labels={"owner": "o", "broker": "run-x"})
_bb = server.BuildBroker(ctx, lambda l: None)
bargv = _bb.build_argv("n", "/c", "img", "1.6", None, [])
_bb.close()
out("bomlens.broker=run-x" in bargv, "the build container carries the run folder's label", bargv)
tr = server.SourceBrokerRun()
tr.root = os.path.join(sb, "touch"); os.mkdir(tr.root)
os.utime(tr.root, (1, 1))
tw = threading.Thread(target=tr._watch, args=(None, 0.1)); tw.start()
time.sleep(0.6); tr.done.set(); tw.join(5)
out(time.time() - os.stat(tr.root).st_mtime < 5, "a running broker touches its run folder", os.stat(tr.root).st_mtime)
sweep = os.path.join(sb, "sweep"); os.mkdir(sweep)
for n in ("run-dead", "run-live", "run-new"):
    os.mkdir(os.path.join(sweep, n))
for n in ("run-dead", "run-live"):
    os.utime(os.path.join(sweep, n), (1, 1))
_live = server._broker_run_live
server._broker_run_live = lambda name: name == "run-live"
server._sweep_broker_dirs(sweep)
server._broker_run_live = _live
out(sorted(os.listdir(sweep)) == ["run-live", "run-new"],
    "the sweep removes an old run folder no container carries, and keeps a live or recent one", os.listdir(sweep))
fbin = os.path.join(sb, "fbin"); os.mkdir(fbin)
dlog = os.path.join(sb, "docker.log")
with open(os.path.join(fbin, "docker"), "w") as f:
    f.write('#!/bin/sh\necho "$*" >> %s\ncase "$*" in *run-fail*) exit 1 ;; esac\n'
            'case "$*" in "ps -aq"*run-dead*status=exited*) echo deadc ;; "ps -aq"*run-live*status=exited*) echo oldc ;; '
            '"ps -q "*run-live*) echo abc ;; esac\nexit 0\n' % dlog)
os.chmod(os.path.join(fbin, "docker"), 0o755)
_path = os.environ["PATH"]; os.environ["PATH"] = fbin + os.pathsep + _path
live = [server._broker_run_live(n) for n in ("run-live", "run-dead", "run-fail")]
os.environ["PATH"] = _path
dl = open(dlog).read().splitlines()
out(live == [True, False, True] and "rm -f deadc" in dl and "rm -f oldc" in dl
    and all("label=bomlens.broker=run-" in l for l in dl if l.startswith("ps")),
    "a run folder counts as live while a running container carries its label, or when the engine cannot say; "
    "stopped containers with the label are removed first", (live, dl))

# The answer for a missing Android SDK image, from the image a scan named.
a1 = server.android_missing_answer(image="bomlens-android-sdk34:latest")
out(a1 and a1["api"] == 34 and a1["key"] == "androidSdkImageMissing" and server.android_missing_answer(image="x34:latest") is None
    and server.android_missing_answer(image="bomlens-android-sdk2:latest") is None,
    "android_missing_answer takes only an image android_image_ref gives", a1)
print("END")
PY
)
while IFS= read -r line; do
    case "$line" in
        "PASS "*) pass "source broker: ${line#PASS }" ;;
        "FAIL "*) fail "source broker: ${line#FAIL }" ;;
        END) ;;
        *) [ -z "$line" ] || echo "    $line" ;;
    esac
done <<< "$SBR"
grep -qx "END" <<< "$SBR" || fail "source broker: the test script did not finish" "$(tail -5 <<< "$SBR")"
rm -rf "$SB"

echo "== the local match engine in a web UI scan =="
cat > "$WORK/me.py" <<'PY'
# The local match engine in a web UI scan, with a fake helper and a stub docker.
import http.client, json, os, signal, socket, subprocess, sys, threading, time, urllib.parse, urllib.request

ROOT, WORK = sys.argv[1], sys.argv[2]
D = os.path.join(WORK, "me"); os.makedirs(os.path.join(D, "bin"), exist_ok=True)
LOG = os.path.join(D, "events.log")
FAILS = []
def check(name, cond, detail=""):
    print("PASS-LINE: " + name if cond else "FAIL: %s %s" % (name, detail))
    if not cond:
        FAILS.append(name)

def script(path, text):
    with open(path, "w") as fh:
        fh.write(text)
    os.chmod(path, 0o755)

script(os.path.join(D, "bin", "docker"), '''#!/bin/bash
echo "docker $*" >> "$ME_LOG"
case "$1" in inspect) echo sha256:$(printf 'b%.0s' $(seq 64)) ;; esac
exit 0
''')
script(os.path.join(D, "hold.sh"), r'''#!/bin/bash
echo "hold $*" >> "$ME_LOG"
case "$1" in
    sweep) sleep "${ME_SWEEP_SLEEP:-0}"; echo "hold sweep-done" >> "$ME_LOG"; exit 0 ;;
    lookup) sleep "${ME_LOOKUP_SLEEP:-0}"; printf '{"state":"%s","edition":"file","version":"2027.01"}\n' "${ME_LOOKUP:-local}"; exit 0 ;;
esac
trap 'echo "hold-signal $$" >> "$ME_LOG"; sleep "${ME_TERM_DELAY:-0}"; echo "hold-clean $$" >> "$ME_LOG"; exit 0' TERM INT HUP
case "${ME_STATE:-local}" in
    local) printf '{"state":"local","address":"http://bomlens-match-engine-%s:5443/scan/direct","network":"bomlens-match-%s","engine":"bomlens-match-engine-%s","edition":"file","version":"2027.01","indexVolume":"bomlens-match-index-2027.01","runId":"1767000000-%s-456","uiId":"0123456789ab","dropSnippets":%s,"messages":["[INFO] engine up"]}\n' $$ $$ $$ $$ "${ME_DROP:-false}" ;;
    unavailable) printf '{"state":"unavailable","why":"the engine did not answer","address":"http://bomlens-match-engine-%s:5443/scan/direct","messages":["[vendored] WARN: the local match engine is not available (x)"]}\n' $$ ;;
    none) printf '{"state":"none","messages":["[vendored] No local match database is installed"]}\n' ;;
    hang) sleep 30 & wait $! ;;
    badmsgs) printf '{"state":"local","address":"http://bomlens-match-engine-%s:5443/scan/direct","network":"bomlens-match-%s","engine":"e","edition":"file","version":"2027.01","messages":5}\n' $$ $$ ;;
esac
cat <&0 >/dev/null &
wait $!
trap '' TERM INT HUP
echo "hold-eof $$" >> "$ME_LOG"; sleep "${ME_EOF_DELAY:-0}"; echo "hold-clean $$" >> "$ME_LOG"
''')
script(os.path.join(D, "run-scan"), r'''#!/bin/bash
trap 'echo "scan-term $PROJECT_NAME" >> "$ME_LOG"; exit 143' TERM
echo "scan $PROJECT_NAME url=[${SCANOSS_API_URL:-}] key=[${SCANOSS_API_KEY:-}] source=[${BOMLENS_MATCH_SOURCE:-}] unavail=[${BOMLENS_MATCH_UNAVAILABLE:-}] snippets=[${SCANOSS_SNIPPETS:-}] keep=[${BOMLENS_KEEP_MATCHES:-}] idxvol=[${BOMLENS_MATCH_INDEX_VOLUME:-}] idxrun=[${BOMLENS_MATCH_RUN_ID:-}]" >> "$ME_LOG"
i=0; while [ "$i" -lt "${ME_SCAN_SLEEP:-0}" ]; do echo tick; sleep 0.2 & wait $!; i=$((i+1)); done
echo "scan-end $PROJECT_NAME" >> "$ME_LOG"
''')
open(os.path.join(D, "marker"), "w").close(); open(os.path.join(D, "sock"), "w").close()

def log():
    try:
        return open(LOG).read().splitlines()
    except OSError:
        return []
def reset():
    open(LOG, "w").close()

def start(server=None, **extra):
    with socket.create_server(("127.0.0.1", 0)) as s:
        port = s.getsockname()[1]
    env = {k: v for k, v in os.environ.items() if not k.startswith(("SCANOSS_", "BOMLENS_", "DOCKER_", "ME_")) and k != "EXTERNAL_LOOKUP"}
    out = os.path.join(D, "out"); os.makedirs(out, exist_ok=True)
    env.update(SBOM_OUTPUT_DIR=out, UI_PORT=str(port), SBOM_UI_HOST_DIR=WORK, SBOM_RUN_SCAN=os.path.join(D, "run-scan"),
               SBOM_MATCH_HOLD=os.path.join(D, "hold.sh"), SBOM_CONTAINER_MARKERS=os.path.join(D, "marker"),
               SBOM_DOCKER_SOCK=os.path.join(D, "sock"), PATH=os.path.join(D, "bin") + ":" + env.get("PATH", ""),
               ME_LOG=LOG, BOMLENS_REATTACH_GRACE="1", HOSTNAME="0123456789ab", BOMLENS_STATE_DIR=os.path.join(D, "state"))
    env.update(extra)
    proc = subprocess.Popen([sys.executable] + (server or [os.path.join(ROOT, "docker/web/server.py")]), env=env,
                            stdout=subprocess.DEVNULL, stderr=open(os.path.join(D, "server.log"), "a"))
    web = "http://127.0.0.1:%d" % port
    for _ in range(100):
        try:
            urllib.request.urlopen(web + "/capabilities").read(); break
        except OSError:
            time.sleep(0.1)
    return proc, web

def stream(web, project, cancel_on=None, **q):
    """A scan's events: (list of (event, data)), or cancelled when the line is in the log."""
    query = dict(project=project, version="1.0", source="current-dir", identify_vendored="true")
    query.update(q)
    sock = socket.create_connection(("127.0.0.1", int(web.rsplit(":", 1)[1])), timeout=60)
    sock.sendall(("GET /scan-stream?%s HTTP/1.0\r\nHost: %s\r\n\r\n" % (urllib.parse.urlencode(query), web[7:])).encode())
    fp = sock.makefile("rb")
    while fp.readline().strip():
        pass
    events, ev = [], None
    if cancel_on:
        sock.settimeout(0.3)
    while True:
        try:
            line = fp.readline()
        except socket.timeout:
            line = b"\n"
        if not line:
            break
        line = line.decode().rstrip("\n")
        if line.startswith("event:"):
            ev = line[6:].strip()
        elif line.startswith("data:"):
            events.append((ev, line[5:].strip()))
            if ev == "done":
                break
        if cancel_on and any(cancel_on in l for l in log()):
            fp.close()
            sock.shutdown(socket.SHUT_RDWR)
            sock.close()
            return events
    sock.close()
    return events

def done(events):
    for ev, data in events:
        if ev == "done":
            return json.loads(data)
def logs(events):
    return [json.loads(d) for ev, d in events if ev == "log"]
def errors(events):
    return [json.loads(d) for ev, d in events if ev == "error"]
def scan_line(project):
    return next((l for l in log() if l.startswith("scan %s " % project)), "")
def wait_for(pred, secs=10):
    end = time.time() + secs
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.1)
    return False
def started():
    return [l for l in log() if l.startswith("hold run ")]

# ---- one scan with the local engine
proc, web = start(ME_SWEEP_SLEEP="2")
try:
    check("the server sweeps leftover engines when it starts, its own included", wait_for(lambda: any(l.startswith("hold sweep ") and "--own" in l and "--ui-id 0123456789ab" in l for l in log())), log())
    check("the sweep is finished before the page answers", "hold sweep-done" in log(), log())
    reset()
    ev = stream(web, "one")
    d = done(ev)
    sl = scan_line("one")
    check("the scan runs with the engine's address, the local marker and no key",
          "url=[http://bomlens-match-engine-" in sl and ":5443/scan/direct]" in sl and "source=[local]" in sl and "key=[]" in sl and "unavail=[]" in sl, sl)
    check("the helper got the image, the UI container id and --join (the scan runs in this container)",
          len(started()) == 1 and "--ui-id 0123456789ab" in started()[0] and "--join 0123456789ab" in started()[0] and "--image sha256:" in started()[0], started())
    check("the engine is gone before the done event", any(l.startswith("hold-eof ") for l in log()), log())
    msgs = " ".join(str(x) for x in logs(ev))
    check("the helper's lines are in the scan log and no notice says the index is unused", "[INFO] engine up" in msgs and "line index is not used" not in msgs, msgs[:400])
    check("the scan gets the index volume and the run id for the lookup container",
          "idxvol=[bomlens-match-index-2027.01]" in sl and "idxrun=[1767000000-" in sl and "-456]" in sl, sl)
    check("the run records what was used", (d or {}).get("scanConfig", {}).get("matchSource") == {"source": "local", "edition": "file", "version": "2027.01"}, (d or {}).get("scanConfig"))
finally:
    proc.terminate(); proc.wait()

# ---- two at once, and the cancel of one
proc, web = start(ME_SCAN_SLEEP="40")
try:
    reset()
    res = {}
    t1 = threading.Thread(target=lambda: res.setdefault("a", stream(web, "pa")))
    t2 = threading.Thread(target=lambda: res.setdefault("b", stream(web, "pb", cancel_on="scan pb ")))
    t1.start(); wait_for(lambda: scan_line("pa")); t2.start()
    wait_for(lambda: scan_line("pa") and scan_line("pb"))
    check("two scans at once have two engines with different addresses",
          len(started()) == 2 and scan_line("pa").split("url=[")[1].split("]")[0] != scan_line("pb").split("url=[")[1].split("]")[0], (started(), scan_line("pa"), scan_line("pb")))
    t2.join()   # the client of "pb" left: that is a cancel
    check("a cancelled scan stops the scan and its engine, and the other engine stays",
          wait_for(lambda: any(l.startswith("scan-term pb") for l in log())) and wait_for(lambda: len([l for l in log() if l.startswith("hold-eof ")]) == 1)
          and not any(l.startswith("scan-term pa") for l in log()), log())
    os.kill(proc.pid, 0)
finally:
    proc.terminate(); proc.wait()
    t1.join(timeout=30)
check("the server ending (SIGTERM) also ends the other engine", wait_for(lambda: any(l.startswith("hold-signal ") for l in log())), log())

# ---- the server is stopped (docker stop sends TERM to the one process): all engines go at once
proc, web = start(ME_SCAN_SLEEP="60", ME_TERM_DELAY="1.5")
try:
    reset()
    ts = [threading.Thread(target=lambda n=n: stream(web, n), daemon=True) for n in ("t1", "t2")]
    for t in ts:
        t.start()
    wait_for(lambda: scan_line("t1") and scan_line("t2"))
    t0 = time.time()
    proc.terminate()
    try:
        rc = proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        rc = None
    took = time.time() - t0
    sigs = [l for l in log() if l.startswith("hold-signal ")]
    check("SIGTERM: every helper is told to end, and the server exits", rc == 143 and len(sigs) == 2, (rc, sigs))
    check("the helpers are ended in parallel (two that take 1.5 s each end in under 2.6 s)", took < 2.6, took)
finally:
    if proc.poll() is None:
        proc.kill()
    subprocess.run(["pkill", "-f", os.path.join(D, "run-scan")], check=False)

# ---- a second signal, and a stop while a helper is already cleaning up: the server waits for the end
proc, web = start(ME_SCAN_SLEEP="60", ME_TERM_DELAY="1.5")
try:
    reset()
    threading.Thread(target=lambda: stream(web, "t3"), daemon=True).start()
    wait_for(lambda: scan_line("t3"))
    proc.terminate(); time.sleep(0.4); proc.send_signal(signal.SIGINT); time.sleep(0.2); proc.terminate()
    rc = proc.wait(timeout=15)
    check("a second signal does not end the server before the helper is done", rc == 143 and any(l.startswith("hold-clean ") for l in log()), (rc, log()))
finally:
    if proc.poll() is None:
        proc.kill()
    subprocess.run(["pkill", "-f", os.path.join(D, "run-scan")], check=False)
proc, web = start(ME_EOF_DELAY="2")
try:
    reset()
    threading.Thread(target=lambda: stream(web, "t4"), daemon=True).start()
    wait_for(lambda: any(l.startswith("hold-eof ") for l in log()))
    proc.terminate()
    rc = proc.wait(timeout=15)
    check("a stop waits for a helper whose scan just ended", rc == 143 and any(l.startswith("hold-clean ") for l in log()), (rc, log()))
finally:
    if proc.poll() is None:
        proc.kill()

# ---- the server is killed
proc, web = start(ME_SCAN_SLEEP="60")
try:
    reset()
    t = threading.Thread(target=lambda: stream(web, "kill"), daemon=True); t.start()
    wait_for(lambda: scan_line("kill"))
    os.kill(proc.pid, signal.SIGKILL); proc.wait()
    check("a killed server: the helper's input closes and it cleans up", wait_for(lambda: any(l.startswith("hold-eof ") for l in log())), log())
finally:
    if proc.poll() is None:
        proc.kill()
    subprocess.run(["pkill", "-f", os.path.join(D, "run-scan")], check=False)

# ---- cases where no engine is started, or an unusual result
def run_case(name, want_hold, want_in_scan, not_in_scan=(), extra_env=None, state=None, q=None, key=None, drop=None):
    env = dict(extra_env or {})
    if state:
        env["ME_STATE"] = state
    if drop:
        env["ME_DROP"] = "true"
    proc, web = start(**env)
    try:
        reset()
        qq = dict(q or {})
        if key:
            cred = json.loads(urllib.request.urlopen(urllib.request.Request(
                web + "/git-cred", data=json.dumps({"token": key}).encode(), headers={"Content-Type": "application/json"})).read())["credId"]
            qq["scanoss_cred"] = cred
        ev = stream(web, "c", **qq)
        sl = scan_line("c")
        ok = bool(started()) == want_hold and all(w in sl for w in want_in_scan) and not any(w in sl for w in not_in_scan)
        check(name, ok, (started(), sl, errors(ev)))
        return ev
    finally:
        proc.terminate(); proc.wait()

# Cancel while the helper is still preparing (it is in the middle of a pull): it is told to end now.
proc, web = start(ME_STATE="hang")
try:
    reset()
    t0 = time.time()
    ev = stream(web, "hg", cancel_on="hold run ")
    check("a cancel during the start ends the helper with TERM, not after its input is closed and 90 s",
          wait_for(lambda: any(l.startswith("hold-signal ") for l in log()), 8) and time.time() - t0 < 9, (time.time() - t0, log()))
    check("and the scan does not start", wait_for(lambda: not scan_line("hg"), 2), log())
finally:
    proc.terminate(); proc.wait()
# An error after the helper started: the engine still goes (the finally of the scan).
proc, web = start(ME_STATE="badmsgs")
try:
    reset()
    ev = stream(web, "bm")
    check("an error in the scan after the engine started: the engine is stopped while the server runs",
          wait_for(lambda: any(l.startswith("hold-eof ") for l in log()), 8) and proc.poll() is None, (log(), (done(ev) or {}).get("ok")))
finally:
    proc.terminate(); proc.wait()

run_case("a blank SCANOSS_API_KEY counts as unset: the engine starts and the blank value is not passed", True, ["source=[local]", "key=[]"], extra_env={"SCANOSS_API_KEY": "   "})
run_case("a blank key or address is not passed to the scan either (no engine here)", False, ["key=[]", "url=[]", "source=[]"],
         extra_env={"SCANOSS_API_KEY": "   ", "SCANOSS_API_URL": "  ", "SBOM_DOCKER_SOCK": os.path.join(D, "no-such.sock")})
run_case("a blank SCANOSS_API_URL counts as unset", True, ["source=[local]", "url=[http://bomlens-match-engine-"], extra_env={"SCANOSS_API_URL": "  "})
run_case("a key entered in the form: no engine, the key goes as before", False, ["key=[ui-typed-key]", "source=[]", "url=[]"], key="ui-typed-key")
run_case("SCANOSS_API_URL on the server: no engine, the scan keeps no local marker", False, ["source=[]"], extra_env={"SCANOSS_API_URL": "https://team.example/api"})
run_case("SCANOSS_API_KEY on the server: no engine", False, ["source=[]"], extra_env={"SCANOSS_API_KEY": "server-key"})
run_case("BOMLENS_MATCH_ENGINE=off: no engine", False, ["source=[]"], extra_env={"BOMLENS_MATCH_ENGINE": "off"})
ev = run_case("BOMLENS_MATCH_ENGINE invalid: the scan is an error and nothing runs", False, [""], not_in_scan=["scan c"], extra_env={"BOMLENS_MATCH_ENGINE": "yes"})
check("the invalid value is named in the error", any("BOMLENS_MATCH_ENGINE=yes is not a valid value" in str(e) for e in errors(ev)), errors(ev))
run_case("no identify_vendored: no engine", False, ["source=[]"], q={"identify_vendored": "false"})
run_case("the engine is not available: the scan gets the marker and an address, never an empty one", True,
         ["source=[local]", "unavail=[1]", "url=[http://"], state="unavailable")
run_case("no database installed: the scan is as before", True, ["source=[]", "url=[]"], state="none")
run_case("the file edition drops partial matches", True, ["snippets=[false]", "keep=[false]"], state=None, drop=True, q={"match_partial": "true"})
run_case("no Docker socket: as before, nothing is started", False, ["source=[]"], extra_env={"SBOM_DOCKER_SOCK": os.path.join(D, "no-such.sock")})
ev = run_case("a plain TCP engine: no engine container, unavailable with the reason", False, ["source=[local]", "unavail=[1]", "url=[http://"],
              extra_env={"DOCKER_HOST": "tcp://127.0.0.1:2375"})
check("the reason is in the scan log", any("plain TCP" in str(x) for x in logs(ev)), logs(ev)[:5])

# ---- the scan form's lookup
proc, web = start()
try:
    reset()
    a = json.loads(urllib.request.urlopen(web + "/match-engine").read())
    b = json.loads(urllib.request.urlopen(web + "/match-engine").read())
    check("/match-engine: the installed database, asked for once in a few seconds",
          a["local"] == {"state": "local", "edition": "file", "version": "2027.01", "why": ""} and a == b and len([l for l in log() if l.startswith("hold lookup")]) == 1, (a, log()))
    check("/match-engine: no container runs for it", not any(l.startswith("docker run") for l in log()), log())
finally:
    proc.terminate(); proc.wait()
for name, env, want in (("an address", {"SCANOSS_API_URL": "https://t.example"}, {"address": True}), ("a key", {"SCANOSS_API_KEY": "k"}, {"envKey": True}),
                        ("off", {"BOMLENS_MATCH_ENGINE": "off"}, {"engine": "off"}), ("no socket", {"SBOM_DOCKER_SOCK": os.path.join(D, "none.sock")}, {}),
                        ("an invalid value", {"BOMLENS_MATCH_ENGINE": "x"}, {"engine": "invalid"})):
    proc, web = start(**env)
    try:
        reset()
        a = json.loads(urllib.request.urlopen(web + "/match-engine").read())
        check("/match-engine with %s: reported, no lookup" % name, a["local"] is None and all(a[k] == v for k, v in want.items()) and not any("hold lookup" in l for l in log()), (a, log()))
    finally:
        proc.terminate(); proc.wait()
proc, web = start(SCANOSS_API_KEY="  ", SCANOSS_API_URL="   ")
try:
    a = json.loads(urllib.request.urlopen(web + "/match-engine").read())
    check("/match-engine: a blank key and a blank address are not settings", a["address"] is False and a["envKey"] is False and a["local"] and a["local"]["state"] == "local", a)
finally:
    proc.terminate(); proc.wait()
# Many requests at once ask for the database once.
proc, web = start(ME_LOOKUP_SLEEP="1")
try:
    reset()
    outs = []
    ths = [threading.Thread(target=lambda: outs.append(urllib.request.urlopen(web + "/match-engine").read())) for _ in range(8)]
    for t in ths:
        t.start()
    for t in ths:
        t.join()
    check("/match-engine: eight requests at once run one lookup and share its answer", len([l for l in log() if l.startswith("hold lookup")]) == 1 and len(set(outs)) == 1 and len(outs) == 8, (len(outs), log()))
finally:
    proc.terminate(); proc.wait()
run_case("a plain TCP engine without an installed database: the scan goes as it did before", False, ["source=[]", "unavail=[]", "url=[]"],
         extra_env={"DOCKER_HOST": "tcp://127.0.0.1:2375", "ME_LOOKUP": "none"})
run_case("a plain TCP engine whose database cannot be read: nothing goes to the public service", False, ["source=[local]", "unavail=[1]", "url=[http://"],
         extra_env={"DOCKER_HOST": "tcp://127.0.0.1:2375", "ME_LOOKUP": "unavailable"})
run_case("this container's id cannot be read, no database installed: the scan is as before", False, ["source=[]", "unavail=[]", "url=[]"],
         extra_env={"HOSTNAME": "", "ME_LOOKUP": "none"})
run_case("this container's id cannot be read, a database installed: nothing goes to the public service", False, ["source=[local]", "unavail=[1]", "url=[http://"],
         extra_env={"HOSTNAME": "", "ME_LOOKUP": "local"})
proc, web = start(DOCKER_HOST="tcp://127.0.0.1:2375")
try:
    a = json.loads(urllib.request.urlopen(web + "/match-engine").read())
    check("/match-engine over plain TCP: unavailable with the reason", a["local"]["state"] == "unavailable" and "TCP" in a["local"]["why"], a)
finally:
    proc.terminate(); proc.wait()

# ---- the build broker cannot be set up: the scan runs in this container, with an engine it can reach
script(os.path.join(D, "fallback.py"), '''import sys
path = sys.argv[1]
text = open(path, encoding="utf-8").read()
patch = """
def source_broker_wanted(): return True
def source_broker_problem(*a, **k): return None
def isolated_scan_sibling(mode, env):
    return {"image": "own:img", "own_image": True, "source_root": "/x", "broker": True, "broker_required": True}, None
def run_sibling_scan(*a, **k):
    e = k["extra_env"]
    with open(os.environ["ME_LOG"], "a") as fh:
        fh.write("sibling net=[%s] idxvol=[%s]\\\\n" % (e.get("BOMLENS_MATCH_NETWORK", ""), e.get("BOMLENS_MATCH_INDEX_VOLUME", "")))
    return SIBLING_BROKER_UNAVAILABLE
"""
main = 'if __name__ == "__main__":'
head, tail = text.rsplit(main, 1)
__file__ = path
exec(compile(head + patch + main + tail, path, "exec"))
''')
proc, web = start(server=[os.path.join(D, "fallback.py"), os.path.join(ROOT, "docker/web/server.py")], SCANOSS_API_KEY=" ")
try:
    reset()
    stream(web, "fb")
    sl, runs = scan_line("fb"), started()
    sib = next((l for l in log() if l.startswith("sibling ")), "")
    check("broker fallback: the sibling had the engine's network", "net=[bomlens-match-" in sib, log())
    check("broker fallback: the first engine ends and a second joins this container before the scan",
          len(runs) == 2 and "--join" not in runs[0] and "--join 0123456789ab" in runs[1]
          and [l.split()[0] for l in log() if l.startswith(("hold run", "hold-clean", "scan fb"))][:4] == ["hold", "hold-clean", "hold", "scan"], log())
    check("broker fallback: the scan asks the second engine, with the run id for the index lookup",
          "source=[local]" in sl and "idxrun=[1767" in sl and "unavail=[]" in sl, sl)
finally:
    proc.terminate(); proc.wait()

# ---- a hold that starts during the shutdown does not survive
import importlib.util
os.environ.update(SBOM_MATCH_HOLD=os.path.join(D, "hold.sh"), ME_LOG=LOG, SBOM_OUTPUT_DIR=os.path.join(D, "out3"), BOMLENS_STATE_DIR=os.path.join(D, "state3"),
                  PATH=os.path.join(D, "bin") + ":" + os.environ.get("PATH", ""))
spec0 = importlib.util.spec_from_file_location("server_mod0", os.path.join(ROOT, "docker/web/server.py"))
srv0 = importlib.util.module_from_spec(spec0); spec0.loader.exec_module(srv0)
reset()
h1 = srv0.MatchEngineHold("img", None, False)
check("a hold answers and is listed", h1.wait_ready(lambda: False).get("state") == "local" and h1.proc in srv0._match_holds, log())
check("the shutdown ends the live hold", srv0.shutdown_match_holds() == 1 and any(l.startswith("hold-signal ") for l in log()), log())
before = len(started())
h2 = srv0.MatchEngineHold("img", None, False)
check("a hold that starts after the shutdown began is refused, and no helper runs",
      h2.proc is None and (h2.result or {}).get("state") == "unavailable" and len(started()) == before and not srv0._match_holds, (h2.result, log()))

# ---- the original of a match after a local scan
os.environ.update(SBOM_OUTPUT_DIR=os.path.join(D, "out2"), BOMLENS_STATE_DIR=os.path.join(D, "state2"))
sys.path.insert(0, os.path.join(ROOT, "docker/lib"))
import importlib.util
spec = importlib.util.spec_from_file_location("server_mod", os.path.join(ROOT, "docker/web/server.py"))
srv = importlib.util.module_from_spec(spec); spec.loader.exec_module(srv)
rdir = os.path.join(os.environ["SBOM_OUTPUT_DIR"], "lo_1.0"); os.makedirs(rdir, exist_ok=True)
json.dump({"matchSource": {"source": "local", "edition": "file", "version": "2027.01"}}, open(os.path.join(rdir, ".scanmeta.json"), "w"))
os.environ["SCANOSS_API_KEY"] = "server-key"; os.environ["SCANOSS_API_URL"] = "https://team.example"
e = srv.origin_env("lo_1.0")
check("origin_env after a local scan: no key, no address, the local marker", "SCANOSS_API_KEY" not in e and "SCANOSS_API_URL" not in e and e.get("BOMLENS_MATCH_SOURCE") == "local", {k: v for k, v in e.items() if "SCANOSS" in k})
srv.keep_scan_scanoss_key("lo_1.0", "typed-key")
check("even a key remembered for the run is not used after a local scan", "SCANOSS_API_KEY" not in srv.origin_env("lo_1.0"))
os.makedirs(os.path.join(os.environ["SBOM_OUTPUT_DIR"], "ot_1.0"), exist_ok=True)
check("a run that did not use the local database keeps the server's environment", srv.origin_env("ot_1.0").get("SCANOSS_API_KEY") == "server-key")
mo = srv._match_origin()
calls = []
mo.download = lambda *a, **k: calls.append(a) or b""
md5 = "0" * 32
try:
    mo.fetch({"hash": md5, "file_url": "https://api.scanoss.com/file_contents/" + md5, "file": "a.c"}, {"BOMLENS_MATCH_SOURCE": "local", "SCANOSS_API_KEY": "k"})
    got = None
except mo.OriginError as err:
    got = (err.code, err.message)
check("a match whose original is only on the service: a clear message, no request", got and got[0] == "not_found" and "local match database" in got[1] and not calls, (got, calls))
try:
    mo.fetch({"hash": md5, "file_url": "https://api.osskb.org/file_contents/" + md5}, {"BOMLENS_MATCH_SOURCE": "local"})
    got = None
except mo.OriginError as err:
    got = err.code
check("the public service is not asked either", got == "not_found" and not calls, (got, calls))
sys.exit(1 if FAILS else 0)
PY
python3 -I "$WORK/me.py" "$ROOT_DIR" "$WORK" > "$WORK/me.out" 2>&1; ME_RC=$?
pass_lines "$WORK/me.out"
[ "$ME_RC" = 0 ] || fail "the local match engine checks for the web UI" "$(grep FAIL "$WORK/me.out" | head -5)"

echo ""
echo "Results: ${PASS} passed, ${FAIL} failed"
[ "$FAIL" -eq 0 ]
