// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

// container.mjs의 순수 로직 단위 테스트(electron 비의존). 실제 Docker 기동/E2E는
// Windows에서 tests/windows-e2e-checklist.md와 desktop 워크플로우로 검증한다.
import assert from "node:assert/strict";
import fs from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import {
  AIBOM_IMAGE,
  APP_VERSION,
  cleanupOrphans,
  DEEP_CVE_IMAGE,
  DEFAULT_IMAGE,
  DESKTOP_LABEL,
  FIRMWARE_IMAGE,
  ContainerError,
  CONTAINER_ERR,
  currentDockerBin,
  defaultGuardStateDir,
  defaultOutputDir,
  detectWsl2Docker,
  dockerStatus,
  EXTRA_CA_TARGET,
  extraCaArgs,
  findFreePort,
  imageEnvArgs,
  proxyEnvArgs,
  imageRef,
  optinImageRef,
  resetDockerBin,
  resolveDockerBin,
  resolveHostDir,
  versionTagBefore1132,
  scanMountArgs,
  settingsMountArgs,
  mavenRepositoryMountArgs,
  gradleUserCacheArgs,
  androidBuildArgs,
  defaultAndroidBuildDir,
  prepareAndroidBuildDir,
} from "../lib/container.mjs";

const pkg = createRequire(import.meta.url)("../package.json");

// cleanupOrphans용 가짜 run: docker 호출을 기록하고 ps 응답만 주입한다.
function fakeRun(psResult) {
  const calls = [];
  const runImpl = async (cmd, args) => {
    calls.push([cmd, ...args]);
    if (args[0] === "ps") return psResult;
    return { code: 0, out: "", err: "" };
  };
  return { calls, runImpl };
}

test("findFreePort returns a usable TCP port", async () => {
  const port = await findFreePort();
  assert.equal(typeof port, "number");
  assert.ok(port > 0 && port < 65536);
});

test("defaultOutputDir sits under the home directory", () => {
  // 환경변수 오버라이드가 없을 때의 기본값(홈/sbom-output)을 검증.
  if (!process.env.SBOM_OUTPUT_DIR) {
    assert.equal(defaultOutputDir(), path.join(os.homedir(), "sbom-output"));
  }
});

test("defaultOutputDir honours SBOM_OUTPUT_DIR when set", () => {
  // server.py와 같은 베이스를 공유하도록, 설정된 출력 디렉터리를 그대로 쓴다
  // (실행별 하위 폴더는 server.py가 이 베이스 아래에 만든다). 공백만 있는 값은
  // 미설정으로 보고 홈/sbom-output 기본값으로 되돌아간다.
  const prev = process.env.SBOM_OUTPUT_DIR;
  try {
    const custom = path.join(os.tmpdir(), "custom-sbom-out");
    process.env.SBOM_OUTPUT_DIR = custom;
    assert.equal(defaultOutputDir(), custom);
    process.env.SBOM_OUTPUT_DIR = "   ";
    assert.equal(defaultOutputDir(), path.join(os.homedir(), "sbom-output"));
  } finally {
    if (prev === undefined) delete process.env.SBOM_OUTPUT_DIR;
    else process.env.SBOM_OUTPUT_DIR = prev;
  }
});

test("defaultGuardStateDir follows bomlens.sh's XDG_STATE_HOME rule on macOS/Linux", () => {
  const home = "/Users/example";
  assert.equal(
    defaultGuardStateDir({ platform: "darwin", env: {}, home }),
    path.join(home, ".local", "state", "bomlens", "scan-guard"),
  );
  assert.equal(
    defaultGuardStateDir({ platform: "linux", env: { XDG_STATE_HOME: "/custom/state" }, home }),
    path.join("/custom/state", "bomlens", "scan-guard"),
  );
});

test("defaultGuardStateDir follows bomlens.sh's LOCALAPPDATA rule on Windows", () => {
  const home = "C:\\Users\\example";
  assert.equal(
    defaultGuardStateDir({ platform: "win32", env: { LOCALAPPDATA: "C:\\Users\\example\\AppData\\Local" }, home }),
    path.join("C:\\Users\\example\\AppData\\Local", "bomlens", "scan-guard"),
  );
  assert.equal(
    defaultGuardStateDir({ platform: "win32", env: {}, home }),
    path.join(home, "AppData", "Local", "bomlens", "scan-guard"),
  );
});

// bomlens.sh's GUARD_STATE_DIR (the CLI) and this function must land on the
// exact same host directory for a given platform+env, or a scan interrupted
// from one launcher is never found by a rescan from the other -- the reason
// this function exists at all. Mirrors bomlens.sh's own branch (both end in
// .../bomlens/scan-guard now; an earlier version of this file put Windows under an
// extra .../bomlens/state/guard, which never matched the CLI's .../bomlens/scan-guard).
test("defaultGuardStateDir lands on the same host directory as bomlens.sh's CLI, per platform", () => {
  const cliGuardStateDir = ({ platform, env, home }) =>
    platform === "win32"
      ? path.join(env.LOCALAPPDATA ?? path.join(home, "AppData", "Local"), "bomlens", "scan-guard")
      : path.join(env.XDG_STATE_HOME ?? path.join(home, ".local", "state"), "bomlens", "scan-guard");

  for (const { platform, env, home } of [
    { platform: "darwin", env: {}, home: "/Users/example" },
    { platform: "linux", env: { XDG_STATE_HOME: "/custom/state" }, home: "/home/example" },
    { platform: "win32", env: { LOCALAPPDATA: "C:\\Users\\example\\AppData\\Local" }, home: "C:\\Users\\example" },
    { platform: "win32", env: {}, home: "C:\\Users\\example" },
  ]) {
    assert.equal(defaultGuardStateDir({ platform, env, home }), cliGuardStateDir({ platform, env, home }));
  }
});

test("defaultGuardStateDir honours SBOM_GUARD_STATE_DIR when set", () => {
  const custom = path.join(os.tmpdir(), "custom-guard-state");
  assert.equal(
    defaultGuardStateDir({ platform: "darwin", env: { SBOM_GUARD_STATE_DIR: custom }, home: "/Users/example" }),
    custom,
  );
});

test("DEFAULT_IMAGE pins the app's own version, not :latest", () => {
  // `:latest`는 릴리스가 아니라 main 최신 빌드를 가리키므로 릴리스 앱이 그것을 받으면
  // 설치한 버전과 도는 스캐너가 어긋난다. 기본값은 이 앱의 package.json 버전이어야 한다.
  if (!process.env.SBOM_SCANNER_IMAGE) {
    assert.equal(DEFAULT_IMAGE, `ghcr.io/sktelecom/bomlens:${APP_VERSION}`);
    assert.notEqual(DEFAULT_IMAGE, "ghcr.io/sktelecom/bomlens:latest");
  }
});

test("APP_VERSION is the packaged app version", () => {
  assert.equal(APP_VERSION, pkg.version);
});

test("imageRef falls back to :latest when the version is unknown", () => {
  // 소스에서 띄운 개발 앱은 버전을 읽지 못할 수 있다. 그때만 예전 동작으로 돌아간다.
  assert.equal(imageRef("bomlens", { version: null }), "ghcr.io/sktelecom/bomlens:latest");
  assert.equal(imageRef("bomlens", { version: "1.2.3" }), "ghcr.io/sktelecom/bomlens:1.2.3");
});

test("sibling images are pinned to the same version as the base image", () => {
  // 형제가 :latest에 남아 있으면 방금 띄운 베이스 이미지와 어긋난다.
  // SBOM_SCANNER_IMAGE가 있으면 형제는 그것을 따르므로(아래 테스트) 여기서는 보지 않는다.
  if (process.env.SBOM_SCANNER_IMAGE) return;
  if (!process.env.SBOM_FIRMWARE_IMAGE) {
    assert.equal(FIRMWARE_IMAGE, `ghcr.io/sktelecom/bomlens-firmware:${APP_VERSION}`);
  }
  if (!process.env.SBOM_AIBOM_IMAGE) {
    assert.equal(AIBOM_IMAGE, `ghcr.io/sktelecom/bomlens-aibom:${APP_VERSION}`);
  }
  if (!process.env.SBOM_DEEP_CVE_IMAGE) {
    assert.equal(DEEP_CVE_IMAGE, `ghcr.io/sktelecom/bomlens-deep-cve:${APP_VERSION}`);
  }
});

test("sibling images follow SBOM_SCANNER_IMAGE the way bomlens.sh does", () => {
  const v = { version: "1.13.3" };
  const d = `sha256:${"0".repeat(64)}`;
  assert.equal(optinImageRef("firmware", { scannerImage: null, ...v }), "ghcr.io/sktelecom/bomlens-firmware:1.13.3");
  assert.equal(optinImageRef("firmware", { scannerImage: "", ...v }), "ghcr.io/sktelecom/bomlens-firmware:1.13.3");
  assert.equal(optinImageRef("aibom", { scannerImage: "ghcr.io/sktelecom/bomlens:1.13.2", ...v }), "ghcr.io/sktelecom/bomlens-aibom:1.13.2");
  assert.equal(optinImageRef("deep-cve", { scannerImage: "ghcr.io/sktelecom/sbom-scanner:1.13.5", ...v }), "ghcr.io/sktelecom/bomlens-deep-cve:1.13.5");
  assert.equal(optinImageRef("firmware", { scannerImage: "registry.example:5000/mirror/bomlens:main", ...v }), "registry.example:5000/mirror/bomlens-firmware:main");
  assert.equal(optinImageRef("firmware", { scannerImage: "ghcr.io/sktelecom/bomlens", ...v }), "ghcr.io/sktelecom/bomlens-firmware:latest");
  assert.equal(optinImageRef("firmware", { scannerImage: `ghcr.io/sktelecom/bomlens:1.13.2@${d}`, ...v }), "ghcr.io/sktelecom/bomlens-firmware:1.13.2");
  // digest만 있으면 앱 버전 태그(버전을 모르면 :latest).
  assert.equal(optinImageRef("firmware", { scannerImage: `ghcr.io/sktelecom/bomlens@${d}`, ...v }), "ghcr.io/sktelecom/bomlens-firmware:1.13.3");
  assert.equal(optinImageRef("firmware", { scannerImage: `ghcr.io/sktelecom/bomlens@${d}`, version: null }), "ghcr.io/sktelecom/bomlens-firmware:latest");
  assert.equal(optinImageRef("deep-cve", { scannerImage: "ghcr.io/sktelecom/bomlens-aibom:1.13.2", ...v }), "ghcr.io/sktelecom/bomlens-deep-cve:1.13.2");
  // 원래 기본값(앱 버전 태그): BomLens 이미지 이름이 아닌 경우, /가 없는 짧은 로컬 이름,
  // 1.13.2보다 낮은 버전 태그.
  assert.equal(optinImageRef("aibom", { scannerImage: "registry.example/team/scanner:2.0", ...v }), "ghcr.io/sktelecom/bomlens-aibom:1.13.3");
  assert.equal(optinImageRef("aibom", { scannerImage: "bomlens:dev", ...v }), "ghcr.io/sktelecom/bomlens-aibom:1.13.3");
  assert.equal(optinImageRef("firmware", { scannerImage: "sbom-scanner:local", ...v }), "ghcr.io/sktelecom/bomlens-firmware:1.13.3");
  assert.equal(optinImageRef("firmware", { scannerImage: "ghcr.io/sktelecom/bomlens:1.13.1", ...v }), "ghcr.io/sktelecom/bomlens-firmware:1.13.3");
  assert.equal(optinImageRef("deep-cve", { scannerImage: "ghcr.io/sktelecom/sbom-scanner:v1.12.0", ...v }), "ghcr.io/sktelecom/bomlens-deep-cve:1.13.3");
});

test("versionTagBefore1132 compares versions number by number", () => {
  const before = ["1.13.1", "1.9.0", "1.13.2-rc1", "v1.13.1", "0.1.0", "1.12.99"];
  const notBefore = ["1.13.2", "v1.13.2", "1.13.10", "2.0.0", "latest", "main", "sha-abc123", "1.13", "1.13.2-", "1.2.3.4"];
  for (const t of before) assert.equal(versionTagBefore1132(t), true, t);
  for (const t of notBefore) assert.equal(versionTagBefore1132(t), false, t);
});

test("imageEnvArgs leaves out an empty image reference", () => {
  assert.deepEqual(
    imageEnvArgs({ SBOM_FIRMWARE_IMAGE: "a/bomlens-firmware:1", SBOM_AIBOM_IMAGE: "", SBOM_DEEP_CVE_IMAGE: undefined }),
    ["-e", "SBOM_FIRMWARE_IMAGE=a/bomlens-firmware:1"],
  );
});

test("cleanupOrphans lists by label and stops each orphan", async () => {
  const { calls, runImpl } = fakeRun({ code: 0, out: "abc123\ndef456\n", err: "" });
  const cleaned = await cleanupOrphans({ runImpl });
  assert.equal(cleaned, 2);
  // ps는 데스크톱 라벨 필터로 조회하고, 각 ID를 stop -t 3으로 정리해야 한다.
  assert.deepEqual(calls, [
    ["docker", "ps", "-q", "--filter", `label=${DESKTOP_LABEL}`],
    ["docker", "stop", "-t", "3", "abc123"],
    ["docker", "stop", "-t", "3", "def456"],
  ]);
});

test("cleanupOrphans keeps the current container via excludeId", async () => {
  // docker ps -q는 짧은 ID, run -d가 돌려준 excludeId는 전체 ID — 접두 일치로 제외한다.
  const { calls, runImpl } = fakeRun({ code: 0, out: "abc123\ndef456\n", err: "" });
  const cleaned = await cleanupOrphans({ runImpl, excludeId: `abc123${"0".repeat(58)}` });
  assert.equal(cleaned, 1);
  assert.deepEqual(calls.slice(1), [["docker", "stop", "-t", "3", "def456"]]);
});

test("cleanupOrphans returns 0 for an empty list without stopping anything", async () => {
  const { calls, runImpl } = fakeRun({ code: 0, out: "\n", err: "" });
  assert.equal(await cleanupOrphans({ runImpl }), 0);
  assert.equal(calls.length, 1);
});

test("cleanupOrphans returns 0 quietly when docker ps fails", async () => {
  const { calls, runImpl } = fakeRun({ code: 1, out: "", err: "docker daemon down" });
  assert.equal(await cleanupOrphans({ runImpl }), 0);
  assert.equal(calls.length, 1);
});

test("ContainerError carries a translatable code and never a message for the user", () => {
  const err = new ContainerError(CONTAINER_ERR.RUN_FAILED, "port is already allocated");
  assert.equal(err.code, "run-failed");
  assert.equal(err.detail, "port is already allocated");
  // 코드 자체가 message가 되어야 로그에 안정적인 검색 키가 남는다.
  assert.equal(err.message, "run-failed");
  assert.ok(err instanceof Error);
  // 사전이 아니라 여기에 한국어가 들어가면 영어 UI로 그대로 샌다.
  for (const code of Object.values(CONTAINER_ERR)) assert.doesNotMatch(code, /[가-힣]/);
});

test("docker binary defaults to PATH so it is never probed eagerly", () => {
  // 기본값이 리터럴이어야 fake-docker(PATH 주입)와 cleanupOrphans 호출 단언이 성립한다.
  assert.equal(currentDockerBin(), "docker");
});

test("resolveDockerBin probes the known Windows install paths in order", () => {
  const env = {
    ProgramFiles: "C:\\Program Files",
    LOCALAPPDATA: "C:\\Users\\u\\AppData\\Local",
    USERPROFILE: "C:\\Users\\u",
    ProgramData: "C:\\ProgramData",
  };
  // Docker Desktop이 있으면 그것을 먼저 고른다.
  assert.equal(
    resolveDockerBin({ platform: "win32", env, exists: () => true }),
    "C:\\Program Files\\Docker\\Docker\\resources\\bin\\docker.exe",
  );
  // Rancher Desktop만 설치된 경우(가장 흔한 오진 상황)를 집어낸다.
  const rancher = "C:\\Users\\u\\.rd\\bin\\docker.exe";
  assert.equal(
    resolveDockerBin({ platform: "win32", env, exists: (p) => p === rancher }),
    rancher,
  );
  // 실제 이 개발 PC의 설치 형태: Program Files 아래 시스템 전역 Rancher Desktop.
  // 관리형 사내 노트북에서 흔한 경로라 반드시 잡아야 한다.
  const rdSystem = "C:\\Program Files\\Rancher Desktop\\resources\\resources\\win32\\bin\\docker.exe";
  assert.equal(
    resolveDockerBin({ platform: "win32", env, exists: (p) => p === rdSystem }),
    rdSystem,
  );
  // 아무것도 없으면 null — 호출부는 "docker"를 그대로 쓰고 미설치로 안내한다.
  assert.equal(resolveDockerBin({ platform: "win32", env, exists: () => false }), null);
});

test("resolveDockerBin skips candidates whose env var is missing", () => {
  // USERPROFILE이 비어 있을 때 "\\.rd\\bin\\docker.exe" 같은 엉뚱한 경로를 만들면 안 된다.
  const seen = [];
  resolveDockerBin({
    platform: "win32",
    env: { ProgramFiles: "C:\\PF", ProgramData: "C:\\PD" },
    exists: (p) => {
      seen.push(p);
      return false;
    },
  });
  assert.deepEqual(seen, [
    "C:\\PF\\Docker\\Docker\\resources\\bin\\docker.exe",
    "C:\\PF\\Rancher Desktop\\resources\\resources\\win32\\bin\\docker.exe",
    "C:\\PD\\chocolatey\\bin\\docker.exe",
  ]);
});

test("resolveDockerBin probes Homebrew and Rancher paths on macOS", () => {
  const brew = "/opt/homebrew/bin/docker";
  assert.equal(
    resolveDockerBin({ platform: "darwin", env: { HOME: "/Users/u" }, exists: (p) => p === brew }),
    brew,
  );
  const rd = "/Users/u/.rd/bin/docker";
  assert.equal(
    resolveDockerBin({ platform: "darwin", env: { HOME: "/Users/u" }, exists: (p) => p === rd }),
    rd,
  );
});

test("scanMountArgs mounts each folder read-only and passes the roots env", () => {
  // bomlens.sh --ui --mount와 같은 계약: /scan-targets/<이름>:ro 마운트 +
  // SBOM_UI_SCAN_ROOTS("<컨테이너 경로>|<호스트 경로>" 줄 단위).
  const args = scanMountArgs(["/data/server-rootfs"]);
  assert.deepEqual(args, [
    "-v",
    "/data/server-rootfs:/scan-targets/server-rootfs:ro",
    "-e",
    "SBOM_UI_SCAN_ROOTS=/scan-targets/server-rootfs|/data/server-rootfs\n",
  ]);
});

test("scanMountArgs dedupes clashing folder names with a numeric suffix", () => {
  const args = scanMountArgs(["/a/rootfs", "/b/rootfs"]);
  assert.equal(args[1], "/a/rootfs:/scan-targets/rootfs:ro");
  assert.equal(args[3], "/b/rootfs:/scan-targets/rootfs-2:ro");
});

test("scanMountArgs names filesystem roots 'root' and sanitizes odd characters", () => {
  // 리눅스 루트("/")와 윈도우 드라이브 루트("C:\")는 마지막 경로 조각이 없다.
  assert.equal(scanMountArgs(["/"])[1], "/:/scan-targets/root:ro");
  assert.equal(scanMountArgs(["C:\\"])[1], "C:\\:/scan-targets/root:ro");
  // 한글·공백 등 허용 밖 문자는 '-'로 치환된다(컨테이너 경로만; 호스트 경로는 그대로).
  assert.equal(scanMountArgs(["/mnt/서버 백업"])[1], "/mnt/서버 백업:/scan-targets/-----:ro");
});

test("scanMountArgs skips blank entries and returns [] for an empty list", () => {
  assert.deepEqual(scanMountArgs([]), []);
  assert.deepEqual(scanMountArgs(["", "   ", null]), []);
});

test("scanMountArgs keeps a Windows folder path intact in mount and env", () => {
  const args = scanMountArgs(["C:\\Users\\me\\extracted-rootfs"]);
  assert.equal(args[1], "C:\\Users\\me\\extracted-rootfs:/scan-targets/extracted-rootfs:ro");
  assert.equal(
    args[3],
    "SBOM_UI_SCAN_ROOTS=/scan-targets/extracted-rootfs|C:\\Users\\me\\extracted-rootfs\n",
  );
});

test("scanMountArgs resolves a symlinked picked folder to its real path", () => {
  // bomlens.sh --ui가 SBOM_UI_HOST_DIR을 pwd -P로 resolve하는 것과 같은 이유:
  // CLI로 같은(심볼릭 링크 너머의) 폴더를 스캔했을 때와 같은 가드 상태 키가 나오려면
  // 여기서도 실제 경로를 써야 한다. 컨테이너 경로 쪽 이름은 사용자가 고른 원래
  // 표기(링크 이름)를 그대로 쓴다 — 바뀌는 건 host 쪽 경로뿐이다.
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "bomlens-scanmount-"));
  const real = path.join(tmp, "real-target");
  fs.mkdirSync(real);
  const link = path.join(tmp, "picked-link");
  fs.symlinkSync(real, link, "dir");
  try {
    const args = scanMountArgs([link]);
    const hostReal = fs.realpathSync.native(real);
    assert.equal(args[1], `${hostReal}:/scan-targets/picked-link:ro`);
    assert.equal(args[3], `SBOM_UI_SCAN_ROOTS=/scan-targets/picked-link|${hostReal}\n`);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("resolveHostDir resolves a symlinked directory and creates a missing one", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "bomlens-hostdir-"));
  try {
    const real = path.join(tmp, "real-out");
    fs.mkdirSync(real);
    const link = path.join(tmp, "out-link");
    fs.symlinkSync(real, link, "dir");
    assert.equal(resolveHostDir(link), fs.realpathSync.native(real));

    const missing = path.join(tmp, "not-yet-created", "sbom-output");
    const resolved = resolveHostDir(missing);
    assert.ok(fs.statSync(missing).isDirectory());
    assert.equal(resolved, fs.realpathSync.native(missing));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// start()는 상태 폴더도 출력 폴더와 같이 실제 경로로 바꿔 마운트한다(entrypoint.sh가
// 두 경로를 비교해 상태 폴더를 빌드 컨테이너에서 가린다).
test("start mounts the guard-state folder by its resolved path, like the output folder", () => {
  const src = fs.readFileSync(new URL("../lib/container.mjs", import.meta.url), "utf8");
  assert.match(src, /const guardStateDir = resolveHostDir\(this\.guardStateDir\);/);
  assert.match(src, /`\$\{guardStateDir\}:\/bomlens-state`/);
  // 스캔 모드 기록 폴더를 사용자 권한으로 먼저 만들어, 명령줄 스캔도 기록을 남길 수 있게 한다.
  assert.match(src, /fs\.mkdirSync\(path\.join\(guardStateDir, "run-records"\), \{ recursive: true \}\)/);
});

test("resolveHostDir falls back to the original string when mkdir/realpath both fail", () => {
  const boom = () => {
    throw new Error("nope");
  };
  assert.equal(resolveHostDir("/some/unresolvable/path", { mkdir: boom, realpath: boom }), "/some/unresolvable/path");
});

// dockerStatus의 -1(spawn 실패, 진짜 못 찾음) vs 그 밖의 0이 아닌 코드(바이너리는 찾아서
// 실행했지만 엔진에 못 붙음) 분류. 실제 회귀: Rancher/Docker Desktop이 설치는 됐지만 꺼져
// 있으면 Windows에서 이게 타임아웃이 아니라 code 1로 빠르게 끝나는데, 예전 코드는 이걸
// "미설치"로 오분류해 이미 설치한 걸 또 설치하라고 안내했다.
test("dockerStatus reports installed+not running when a found binary can't reach the engine", async () => {
  resetDockerBin();
  const runImpl = async () => ({ code: 1, out: "", err: "cannot connect to the docker daemon" });
  const status = await dockerStatus({ runImpl });
  assert.deepEqual(status, { installed: true, running: false });
});

test("dockerStatus retries known install paths on any non-zero, non-timeout code", async () => {
  resetDockerBin();
  const calls = [];
  const runImpl = async (cmd) => {
    calls.push(cmd);
    // 첫 시도("docker")는 PATH에 없어 ENOENT, 재탐색으로 찾은 경로는 실행은 되지만
    // 엔진에 못 붙어 code 1.
    return cmd === "docker" ? { code: -1, out: "", err: "" } : { code: 1, out: "", err: "" };
  };
  const resolveDockerBinImpl = () => "C:\\Program Files\\Rancher Desktop\\...\\docker.exe";
  const status = await dockerStatus({ runImpl, resolveDockerBinImpl });
  assert.deepEqual(status, { installed: true, running: false });
  assert.deepEqual(calls, ["docker", "C:\\Program Files\\Rancher Desktop\\...\\docker.exe"]);
});

test("dockerStatus reports not-installed only when spawn fails even after the retry", async () => {
  resetDockerBin();
  const runImpl = async () => ({ code: -1, out: "", err: "" });
  const detectWsl2DockerImpl = async () => false;
  const status = await dockerStatus({
    runImpl,
    resolveDockerBinImpl: () => null,
    detectWsl2DockerImpl,
  });
  assert.deepEqual(status, { installed: false, running: false, wsl2Only: false });
});

test("dockerStatus flags wsl2Only when WSL2 has a working Docker engine but native lookup failed", async () => {
  resetDockerBin();
  const runImpl = async () => ({ code: -1, out: "", err: "" });
  const detectWsl2DockerImpl = async () => true;
  const status = await dockerStatus({
    runImpl,
    resolveDockerBinImpl: () => null,
    detectWsl2DockerImpl,
  });
  assert.deepEqual(status, { installed: false, running: false, wsl2Only: true });
});

test("dockerStatus still treats a stalled engine as installed+not running (timeout path unchanged)", async () => {
  resetDockerBin();
  const runImpl = async () => ({ code: -2, out: "", err: "", timedOut: true });
  const status = await dockerStatus({ runImpl });
  assert.deepEqual(status, { installed: true, running: false });
});

test("detectWsl2Docker is false on non-Windows without spawning anything", async () => {
  const runImpl = async () => {
    throw new Error("should not be called on non-win32");
  };
  assert.equal(await detectWsl2Docker({ runImpl, platform: "darwin" }), false);
});

test("detectWsl2Docker reflects whether `wsl.exe -- docker info` succeeds", async () => {
  const calls = [];
  const ok = async (cmd, args) => {
    calls.push([cmd, ...args]);
    return { code: 0, out: "", err: "" };
  };
  assert.equal(await detectWsl2Docker({ runImpl: ok, platform: "win32" }), true);
  assert.deepEqual(calls, [["wsl.exe", "--", "docker", "info"]]);

  const fail = async () => ({ code: 1, out: "", err: "" });
  assert.equal(await detectWsl2Docker({ runImpl: fail, platform: "win32" }), false);
});

test("extraCaArgs mounts SBOM_EXTRA_CA_CERTS read-only and names it in the container", () => {
  assert.deepEqual(extraCaArgs({ env: {} }), []);
  const pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
  const args = extraCaArgs({ env: { SBOM_EXTRA_CA_CERTS: "/etc/proxy-ca.pem" }, readFile: () => pem });
  assert.deepEqual(args, [
    "--mount",
    `type=bind,source=${path.resolve("/etc/proxy-ca.pem")},target=${EXTRA_CA_TARGET},readonly`,
    "-e",
    "BOMLENS_EXTRA_CA_CERTS=/bomlens-ca/extra.pem",
  ]);
});

test("extraCaArgs refuses a missing file or one with no PEM certificate", () => {
  const missing = () => {
    throw new Error("ENOENT");
  };
  for (const readFile of [missing, () => "not a certificate"]) {
    assert.throws(
      () => extraCaArgs({ env: { SBOM_EXTRA_CA_CERTS: "/nope/ca.pem" }, readFile }),
      (err) => err instanceof ContainerError && err.code === CONTAINER_ERR.EXTRA_CA_INVALID && err.detail === "/nope/ca.pem",
    );
  }
  // A comma would split the --mount value into another option.
  const pem = () => "-----BEGIN CERTIFICATE-----\n";
  assert.throws(
    () => extraCaArgs({ env: { SBOM_EXTRA_CA_CERTS: "/certs/a,readonly=false/ca.pem" }, readFile: pem }),
    (err) => err instanceof ContainerError && err.code === CONTAINER_ERR.EXTRA_CA_INVALID,
  );
});

test("start passes the source-scan image settings to the UI container by name", () => {
  // bomlens.sh --ui와 같은 계약: 값 없이 이름만 넘겨 docker가 이 프로세스의
  // 환경에서 읽게 한다. SBOM_PULL은 Java 재실행 이미지를 받을지 정한다.
  const src = fs.readFileSync(new URL("../lib/container.mjs", import.meta.url), "utf8");
  for (const name of ["CDXGEN_IMAGE_PREFIX", "CDXGEN_JAVA_IMAGE", "SBOM_PULL"]) {
    assert.match(src, new RegExp(`"-e",\\s*"${name}",`), name);
  }
});

test("start passes the local match engine settings by name, never with a value", () => {
  // 복사해 넣은 오픈소스 탐지가 쓰는 로컬 일치 엔진: off 또는 엔진 이미지. 값은 넘기지 않는다.
  const src = fs.readFileSync(new URL("../lib/container.mjs", import.meta.url), "utf8");
  for (const name of ["BOMLENS_MATCH_ENGINE", "BOMLENS_MATCH_ENGINE_IMAGE"]) {
    assert.match(src, new RegExp(`"-e",\\s*"${name}",`), name);
    assert.doesNotMatch(src, new RegExp(`"${name}=`), `${name} must not carry a value`);
  }
});

test("the UI container gets time to remove its local match engines when the app quits", () => {
  const src = fs.readFileSync(new URL("../lib/container.mjs", import.meta.url), "utf8");
  assert.match(src, /await run\(dockerBin, \["stop", "-t", "10", id\]\);/);
});

test("androidBuildArgs mounts the build files read-only only when a Dockerfile is there", () => {
  const present = androidBuildArgs("/res/docker/android", { exists: () => true });
  assert.deepEqual(present, [
    "-v",
    "/res/docker/android:/opt/bomlens-android-build:ro",
    "-e",
    "BOMLENS_ANDROID_BUILD_DIR=/opt/bomlens-android-build",
  ]);
  assert.deepEqual(androidBuildArgs("/res/docker/android", { exists: () => false }), []);
  assert.deepEqual(androidBuildArgs("", { exists: () => true }), []);
});

test("defaultAndroidBuildDir points into resources when packaged and into the repo otherwise", () => {
  assert.match(defaultAndroidBuildDir({ packaged: true, resourcesPath: "/app/resources" }).replaceAll("\\", "/"), /\/app\/resources\/docker\/android$/);
  assert.match(defaultAndroidBuildDir({ packaged: false }).replaceAll("\\", "/"), /docker\/android$/);
});

test("prepareAndroidBuildDir copies the recipe under the user data folder and skips on failure", () => {
  const calls = [];
  const dest = prepareAndroidBuildDir({
    source: "/Applications/BomLens.app/Contents/Resources/docker/android",
    destRoot: "/Users/me/Library/Application Support/BomLens",
    exists: () => true,
    remove: (t) => calls.push(["remove", t]),
    copy: (a, b) => calls.push(["copy", a, b]),
  });
  assert.equal(dest.replaceAll("\\", "/"), "/Users/me/Library/Application Support/BomLens/android-build");
  assert.equal(calls[0][0], "remove");
  assert.equal(calls[1][0], "copy");
  const failing = () => {
    throw new Error("EACCES");
  };
  assert.equal(
    prepareAndroidBuildDir({ source: "/s", destRoot: "/d", exists: () => true, remove: () => {}, copy: failing }),
    "",
  );
  assert.equal(prepareAndroidBuildDir({ source: "/s", destRoot: "/d", exists: () => false }), "");
  assert.equal(prepareAndroidBuildDir({ source: "", destRoot: "/d" }), "");
});

test("prepareAndroidBuildDir copies real files over a stale copy", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "bomlens-android-"));
  try {
    const source = path.join(tmp, "src");
    const root = path.join(tmp, "user data");
    fs.mkdirSync(source);
    fs.mkdirSync(path.join(root, "android-build"), { recursive: true });
    fs.writeFileSync(path.join(root, "android-build", "stale"), "x");
    fs.writeFileSync(path.join(source, "Dockerfile"), "FROM scratch\n");
    const dest = prepareAndroidBuildDir({ source, destRoot: root });
    assert.equal(fs.readFileSync(path.join(dest, "Dockerfile"), "utf8"), "FROM scratch\n");
    assert.equal(fs.existsSync(path.join(dest, "stale")), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("androidBuildArgs keeps Windows paths with a drive letter, spaces and Korean names in one argument", () => {
  const dir = "C:\\Users\\홍 길동\\AppData\\Roaming\\BomLens\\android-build";
  const args = androidBuildArgs(dir, { exists: () => true });
  assert.equal(args[0], "-v");
  assert.equal(args[1], `${dir}:/opt/bomlens-android-build:ro`);
  assert.equal(args.length, 4);
});

test("settingsMountArgs mounts only the settings files that exist, read-only, at the CLI's paths", () => {
  const present = new Set([
    path.join("/home/u", ".m2", "settings.xml"),
    path.join("/home/u", ".gradle", "gradle.properties"),
    path.join("/home/u", ".gradle", "init.d"),
  ]);
  const args = settingsMountArgs({
    home: "/home/u",
    isFile: (p) => present.has(p) && !p.endsWith("init.d"),
    isDir: (p) => present.has(p) && p.endsWith("init.d"),
  });
  assert.deepEqual(args, [
    "-v", `${path.join("/home/u", ".m2", "settings.xml")}:/bomlens-settings/m2/settings.xml:ro`,
    "-v", `${path.join("/home/u", ".gradle", "gradle.properties")}:/bomlens-settings/gradle/gradle.properties:ro`,
    "-v", `${path.join("/home/u", ".gradle", "init.d")}:/bomlens-settings/gradle/init.d:ro`,
  ]);
});

test("gradleUserCacheArgs mounts the Gradle cache and wrapper folders that exist, read-only", () => {
  const caches = path.join("/home/u", ".gradle", "caches");
  const dists = path.join("/home/u", ".gradle", "wrapper", "dists");
  const both = new Set([path.join(caches, "modules-2"), dists]);
  assert.deepEqual(gradleUserCacheArgs({ home: "/home/u", env: {}, isDir: (p) => both.has(p) }), [
    "-v", `${caches}:/bomlens-user-cache/gradle:ro`,
    "-v", `${dists}:/bomlens-user-cache/gradle-wrapper:ro`,
  ]);
  // GRADLE_USER_HOME wins over ~/.gradle.
  const gh = path.join("/data", "gh");
  assert.deepEqual(gradleUserCacheArgs({
    home: "/home/u", env: { GRADLE_USER_HOME: gh }, isDir: (p) => p === path.join(gh, "caches", "modules-2"),
  }), ["-v", `${path.join(gh, "caches")}:/bomlens-user-cache/gradle:ro`]);
  // No modules-2: nothing; the opt-out: nothing.
  assert.deepEqual(gradleUserCacheArgs({ home: "/home/u", env: {}, isDir: () => false }), []);
  assert.deepEqual(gradleUserCacheArgs({
    home: "/home/u", env: { BOMLENS_GRADLE_USER_CACHE: "false" }, isDir: (p) => both.has(p),
  }), []);
});

test("settingsMountArgs covers every file the CLI mounts and nothing when none exist", () => {
  const all = settingsMountArgs({ home: "/h", isFile: () => true, isDir: () => true });
  const targets = all.filter((_, i) => i % 2 === 1).map((v) => v.split(":")[1]);
  assert.deepEqual(targets, [
    "/bomlens-settings/m2/settings.xml",
    "/bomlens-settings/m2/settings-security.xml",
    "/bomlens-settings/gradle/gradle.properties",
    "/bomlens-settings/gradle/init.gradle",
    "/bomlens-settings/gradle/init.gradle.kts",
    "/bomlens-settings/gradle/init.d",
  ]);
  assert.ok(all.filter((_, i) => i % 2 === 1).every((v) => v.endsWith(":ro")));
  assert.deepEqual(settingsMountArgs({ home: "/h", isFile: () => false, isDir: () => false }), []);
  assert.deepEqual(settingsMountArgs({ home: "" }), []);
});

test("mavenRepositoryMountArgs mounts ~/.m2/repository read-only when it exists", () => {
  const repo = path.join("/home/u", ".m2", "repository");
  const args = mavenRepositoryMountArgs({
    home: "/home/u",
    env: {},
    readFile: () => null,
    isDir: (p) => p === repo,
  });
  assert.deepEqual(args, ["-v", `${repo}:/bomlens-settings/m2/repository:ro`]);
  assert.deepEqual(mavenRepositoryMountArgs({ home: "/home/u", env: {}, readFile: () => null, isDir: () => false }), []);
  assert.deepEqual(mavenRepositoryMountArgs({ home: "", env: {}, readFile: () => null, isDir: () => true }), []);
});

test("mavenRepositoryMountArgs follows <localRepository> outside comments and honours the opt-out", () => {
  const settings = [
    "<settings>",
    "  <!-- <localRepository>/commented/out</localRepository> -->",
    "  <localRepository>${user.home}/maven-repo</localRepository>",
    "</settings>",
  ].join("\n");
  const seen = [];
  const args = mavenRepositoryMountArgs({
    home: "/home/u",
    env: {},
    readFile: () => settings,
    isDir: (p) => (seen.push(p), true),
  });
  assert.deepEqual(args, ["-v", "/home/u/maven-repo:/bomlens-settings/m2/repository:ro"]);
  assert.deepEqual(seen, ["/home/u/maven-repo"]);
  for (const value of ["false", "0"]) {
    assert.deepEqual(
      mavenRepositoryMountArgs({ home: "/home/u", env: { BOMLENS_MAVEN_USER_REPOSITORY: value }, readFile: () => null, isDir: () => true }),
      [],
    );
  }
  // 다른 속성이나 상대 경로는 추측하지 않는다.
  for (const value of ["${env.M2}/repo", "relative/repo"]) {
    assert.deepEqual(
      mavenRepositoryMountArgs({
        home: "/home/u",
        env: {},
        readFile: () => `<settings><localRepository>${value}</localRepository></settings>`,
        isDir: () => true,
      }),
      [],
    );
  }
});

test("proxyEnvArgs passes the proxy settings by name and leaves out a loopback proxy", () => {
  const env = {
    HTTP_PROXY: "http://proxy.example.com:3128",
    https_proxy: "http://user:secret@proxy.example.com:3128",
    HTTPS_PROXY: "http://127.0.0.1:3128",
    http_proxy: "localhost:3128",
    NO_PROXY: "localhost,.example.com",
    no_proxy: "",
  };
  const args = proxyEnvArgs({ env });
  assert.deepEqual(args, ["-e", "HTTP_PROXY", "-e", "NO_PROXY", "-e", "https_proxy"]);
  assert.ok(args.every((a) => a === "-e" || /^[A-Za-z_]+$/.test(a)), "only variable names on the command line, no values");
  for (const v of ["http://localhost", "https://localhost/", "[::1]:8080", "http://[::1]:3128", "127.0.0.2:80"]) {
    assert.deepEqual(proxyEnvArgs({ env: { HTTP_PROXY: v } }), [], v);
  }
  assert.deepEqual(proxyEnvArgs({ env: { HTTP_PROXY: "http://localhost.corp.example:3128" } }), ["-e", "HTTP_PROXY"]);
  assert.deepEqual(proxyEnvArgs({ env: {} }), []);
});
