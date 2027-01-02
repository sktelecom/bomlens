// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

// BomLens UI 컨테이너 수명주기 관리(순수 Node — electron 비의존, 단위 테스트 가능).
//
// onot의 lib/sidecar.mjs가 PyInstaller 바이너리를 spawn하는 자리에서, 우리는 Docker로
// `MODE=UI` 컨테이너를 띄운다. 우리 웹 UI 백엔드(docker/web/server.py)와 React SPA는 이미
// 스캐너 이미지 안에 들어 있으므로, BrowserWindow는 이 컨테이너가 서빙하는 localhost를
// 그대로 로드하면 된다. 마운트 구성은 scripts/bomlens-ui.bat과 동일하다.
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// 이 앱이 배포된 버전. package.json은 asar 루트에 있고 이 파일은 그 아래 lib/에 있으므로,
// 패키징된 앱에서도 상대 경로가 그대로 성립한다. 읽지 못하면 null(개발 실행 등).
function readAppVersion(req = createRequire(import.meta.url)) {
  try {
    const v = req("../package.json")?.version;
    return typeof v === "string" && v.trim() !== "" ? v.trim() : null;
  } catch {
    return null;
  }
}

// 앱이 받아 쓸 이미지 태그.
//
// 왜 `:latest`가 아닌가: 그 태그는 릴리스가 아니라 main 최신 빌드를 가리킨다. 릴리스 앱이
// 그것을 받으면 사용자가 설치한 버전과 실제로 도는 스캐너가 어긋나고, 앱이 백그라운드로
// 다시 받으므로 같은 앱이 날마다 다른 스캐너를 돌리게 된다. 그러면 사용자가 신고한 결과를
// 버전으로 재현할 수 없고, 릴리스 검증이 데스크톱 앱 경로를 보증하지 못한다.
//
// 버전을 읽지 못하는 실행(소스에서 띄운 개발 앱)에서만 `:latest`로 돌아간다.
export const APP_VERSION = readAppVersion();

export function imageRef(name, { version = APP_VERSION } = {}) {
  return `ghcr.io/sktelecom/${name}:${version ?? "latest"}`;
}

export const DEFAULT_IMAGE = process.env.SBOM_SCANNER_IMAGE || imageRef("bomlens");

// 데스크톱 앱이 띄운 UI 컨테이너 식별 라벨. 앱이 강제 종료되면 --rm 컨테이너도 살아남는데,
// 다음 기동 때 이 라벨로 고아를 찾아 정리한다(cleanupOrphans).
export const DESKTOP_LABEL = "bomlens.desktop=1";

// 컨테이너 기동 실패 사유. 문구가 아니라 코드로 던져야 i18n.mjs가 사용자 언어로 옮길 수 있다
// (여기서 한국어 문자열을 던지면 영어 UI에 한국어가 그대로 샌다). detail은 docker가 준
// 원문 등 번역하지 않는 부가 정보.
export const CONTAINER_ERR = {
  RUN_FAILED: "run-failed",
  EXITED_EARLY: "exited-early",
  NOT_READY: "not-ready",
  EXTRA_CA_INVALID: "extra-ca-invalid",
};

export class ContainerError extends Error {
  constructor(code, detail = "") {
    super(code);
    this.name = "ContainerError";
    this.code = code;
    this.detail = detail;
  }
}

// Opt-in scan images the base UI container launches as SIBLING containers (via
// the mounted host Docker socket) for firmware and AI-model inputs — the GPL
// firmware tools and the heavy aibom deps can't live in the permissive-only
// base image. Passed into the container as env so both sides agree on the refs, and
// pinned to the app's own version for the same reason DEFAULT_IMAGE is: a sibling left
// on `:latest` drifts away from the base image the app just launched.
//
// SBOM_SCANNER_IMAGE로 베이스 이미지를 바꾸면 형제도 그것을 따른다. bomlens.sh의
// optin_image_ref와 같은 규칙이다. 레지스트리 경로(/)가 있는 BomLens 이미지 이름(bomlens,
// 옛 별칭 sbom-generator, sbom-scanner, opt-in 이미지 자신)이면 같은 경로와 같은 태그의
// bomlens-<suffix>를 쓴다. digest만 있으면 베이스 이미지 자신만 가리키므로 앱 버전 태그를
// 쓰고, 태그도 digest도 없으면 :latest를 쓴다. 다음 경우에는 원래 기본값(앱 버전 태그)을
// 쓴다: /가 없는 짧은 이름(Docker Hub로 해석되므로 로컬 빌드로 본다), 다른 이름, 1.13.2보다
// 낮은 버전 태그. 각 이미지의 SBOM_*_IMAGE가 비어 있지 않으면 그것이 우선한다.
const BOMLENS_IMAGE_NAMES = [
  "bomlens", "sbom-generator", "sbom-scanner",
  "bomlens-firmware", "bomlens-aibom", "bomlens-deep-cve", "bomlens-deep-license",
  "sbom-scanner-firmware", "sbom-scanner-aibom",
];
const VERSION_TAG = /^v?([0-9]+)\.([0-9]+)\.([0-9]+)(-[0-9A-Za-z.-]+)?$/;

// 태그가 1.13.2보다 낮은 버전(1.2.3, v1.2.3, 1.2.3-rc1)인지. 숫자 단위로 비교하고,
// 사전 배포판은 같은 번호의 정식판보다 낮다. bomlens.sh의 _version_tag_before_1132와 같다.
export function versionTagBefore1132(tag) {
  const m = VERSION_TAG.exec(tag);
  if (!m) return false;
  const key = [m[1], m[2], m[3]].map(BigInt);
  const floor = [1n, 13n, 2n];
  for (let i = 0; i < 3; i++) {
    if (key[i] !== floor[i]) return key[i] < floor[i];
  }
  return m[4] !== undefined;
}

export function optinImageRef(suffix, { scannerImage = process.env.SBOM_SCANNER_IMAGE, version = APP_VERSION } = {}) {
  if (scannerImage) {
    const at = scannerImage.indexOf("@");
    const ref = at >= 0 ? scannerImage.slice(0, at) : scannerImage;
    const slash = ref.lastIndexOf("/");
    const prefix = slash >= 0 ? ref.slice(0, slash + 1) : "";
    const last = ref.slice(slash + 1);
    const colon = last.indexOf(":");
    const name = colon >= 0 ? last.slice(0, colon) : last;
    let tag = colon >= 0 && colon < last.length - 1 ? last.slice(colon + 1) : "latest";
    if (prefix && BOMLENS_IMAGE_NAMES.includes(name) && !versionTagBefore1132(tag)) {
      if (at >= 0 && colon < 0) tag = version ?? "latest";
      return `${prefix}bomlens-${suffix}:${tag}`;
    }
  }
  return imageRef(`bomlens-${suffix}`, { version });
}

// 빈 문자열은 지정하지 않은 것으로 본다(bomlens.sh의 ${VAR:-...}와 같다).
export const FIRMWARE_IMAGE = process.env.SBOM_FIRMWARE_IMAGE || optinImageRef("firmware");
export const AIBOM_IMAGE = process.env.SBOM_AIBOM_IMAGE || optinImageRef("aibom");
export const DEEP_CVE_IMAGE = process.env.SBOM_DEEP_CVE_IMAGE || optinImageRef("deep-cve");

// 결과 저장 폴더. 두 엔진(Rancher/Docker Desktop) 모두 기본 공유하는 홈 디렉터리 아래.
// SBOM_OUTPUT_DIR로 베이스를 바꿀 수 있다(실행별 하위 폴더는 server.py가 그 아래에 만든다).
export function defaultOutputDir() {
  const override = process.env.SBOM_OUTPUT_DIR;
  return override && override.trim() ? override : path.join(os.homedir(), "sbom-output");
}

// 호스트에 영구히 남는 가드 상태 폴더. "디렉터리 경로" 스캔이 너무 거칠게 죽어
// (강제 종료, OOM, 호스트 재부팅) entrypoint.sh의 정상 정리조차 돌지 못했을 때, 같은 폴더의
// 다음 스캔이 이 폴더에 남은 기록으로 소스 트리에 남은 산출물을 마저 치운다. bomlens.sh의
// GUARD_STATE_DIR과 같은 규칙(XDG_STATE_HOME 우선, 없으면 홈 아래 .local/state; Windows는
// LOCALAPPDATA 아래)을 순수 Node로 재현한다.
export function defaultGuardStateDir({ platform = process.platform, env = process.env, home = os.homedir() } = {}) {
  const override = env.SBOM_GUARD_STATE_DIR;
  if (override && override.trim()) return override;
  if (platform === "win32") {
    return path.join(env.LOCALAPPDATA ?? path.join(home, "AppData", "Local"), "bomlens", "scan-guard");
  }
  return path.join(env.XDG_STATE_HOME ?? path.join(home, ".local", "state"), "bomlens", "scan-guard");
}

// outputDir을 pwd -P와 같은 뜻으로 resolve한다: bomlens.sh --ui가 SBOM_UI_HOST_DIR을
// resolve하는 것과 맞춰, 심볼릭 링크가 낀 폴더를 골라도 CLI로 같은 폴더를 스캔했을 때와
// 같은 가드 상태 키가 나오게 한다. 아직 없는 폴더는 만들고(도커가 마운트 시 자동 생성하던
// 것과 같은 효과), 만들거나 resolve하지 못하면 원래 문자열 그대로 최선 노력으로 진행한다
// (컨테이너 기동을 막을 이유는 아니다).
export function resolveHostDir(dir, { mkdir = fs.mkdirSync, realpath = fs.realpathSync.native } = {}) {
  try {
    mkdir(dir, { recursive: true });
  } catch {
    /* best-effort */
  }
  try {
    return realpath(dir);
  } catch {
    return dir;
  }
}

// 형제 이미지 참조를 docker run -e 인자로 변환한다(순수). 값이 비어 있으면 그 변수는
// 넘기지 않는다(그러면 server.py가 자기 기본값을 쓴다).
export function imageEnvArgs(images = {}) {
  const args = [];
  for (const [key, value] of Object.entries(images)) {
    if (value) args.push("-e", `${key}=${value}`);
  }
  return args;
}

// 프록시 설정(HTTP_PROXY, HTTPS_PROXY, NO_PROXY와 소문자 이름)을 이름만 docker run 인자로
// 변환한다(순수). 값은 docker가 이 프로세스의 환경에서 읽으므로 인자에 남지 않는다.
// bomlens.sh --ui, bomlens-ui.bat과 같은 규칙: 이 기기의 루프백(127.x, localhost, [::1])을
// 가리키는 프록시는 컨테이너 안에서는 컨테이너 자신이므로 넘기지 않는다. server.py가
// 받은 값을 스캔 컨테이너에 다시 넘긴다.
export const PROXY_ENV_NAMES = ["HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy"];
const LOOPBACK_PROXY = /^(?:.*:\/\/)?(?:127\.|localhost(?:[:/]|$)|\[::1\])/i;
export function proxyEnvArgs({ env = process.env } = {}) {
  const args = [];
  for (const name of PROXY_ENV_NAMES) {
    const value = env[name];
    if (!value) continue;
    if (!/no_proxy/i.test(name) && LOOPBACK_PROXY.test(value)) continue;
    args.push("-e", name);
  }
  return args;
}

// TLS를 검사하는 프록시의 CA 번들(SBOM_EXTRA_CA_CERTS, PEM)을 docker run 인자로 변환한다.
// bomlens.sh --ui와 같은 규칙: 읽기 전용으로 /bomlens-ca/extra.pem에 붙이고
// BOMLENS_EXTRA_CA_CERTS로 그 경로를 알린다. UI 컨테이너가 띄우는 형제 컨테이너는
// --volumes-from으로 같은 파일을 본다. 읽을 수 없거나 PEM 인증서가 없는 파일, 또는 경로에
// 쉼표나 큰따옴표가 있어 --mount 값을 나눠 버리는 파일이면 시작하지 않고 그 경로와 함께
// EXTRA_CA_INVALID를 던진다. 그냥 넘어가면 모든 HTTPS 호출이 나중에 실패한다.
// -v 대신 --mount를 쓴다. 엔진의 VM이 그 폴더를 공유하지 않으면(Colima, Rancher Desktop)
// -v는 빈 폴더를 붙이지만 --mount는 docker run을 바로 실패시킨다.
export const EXTRA_CA_TARGET = "/bomlens-ca/extra.pem";
export function extraCaArgs({ env = process.env, readFile = (p) => fs.readFileSync(p, "utf8") } = {}) {
  const file = String(env.SBOM_EXTRA_CA_CERTS ?? "").trim();
  if (!file) return [];
  const source = path.resolve(file);
  if (/[,"]/.test(source)) throw new ContainerError(CONTAINER_ERR.EXTRA_CA_INVALID, file);
  let text;
  try {
    text = readFile(file);
  } catch {
    throw new ContainerError(CONTAINER_ERR.EXTRA_CA_INVALID, file);
  }
  if (!String(text).includes("-----BEGIN CERTIFICATE-----")) {
    throw new ContainerError(CONTAINER_ERR.EXTRA_CA_INVALID, file);
  }
  return [
    "--mount",
    `type=bind,source=${source},target=${EXTRA_CA_TARGET},readonly`,
    "-e",
    `BOMLENS_EXTRA_CA_CERTS=${EXTRA_CA_TARGET}`,
  ];
}

// 추가 스캔 대상 폴더(--ui --mount의 데스크톱판)를 docker run 인자로 변환한다(순수 —
// 단위 테스트 가능). bomlens.sh와 같은 규칙: 폴더 이름을 안전한 문자로 정리해
// /scan-targets/<이름>에 읽기 전용으로 붙이고, 겹치면 -2, -3을 덧붙인다. 서버에는
// SBOM_UI_SCAN_ROOTS("<컨테이너 경로>|<호스트 경로>" 줄 단위)로 전달한다.
export function scanMountArgs(dirs = []) {
  const args = [];
  const seen = new Set();
  let scanRoots = "";
  for (const dir of dirs) {
    const trimmed = String(dir ?? "").trim();
    if (!trimmed) continue;
    // 끝의 구분자를 떼고 마지막 경로 조각을 이름으로 쓴다(윈도우 드라이브 루트
    // "C:\" 는 조각이 없어 아래 루트 폴백을 탄다). 이름은 사용자가 고른 원래
    // 표기 그대로 쓴다 — resolve로 바뀌는 것은 아래 host 쪽 경로뿐이다.
    const segments = trimmed.split(/[/\\]+/).filter((s) => s && !/^[A-Za-z]:$/.test(s));
    let name = (segments[segments.length - 1] ?? "").replace(/[^A-Za-z0-9._-]/g, "-");
    if (!name || name === "-" || name === "." || name === "..") name = "root";
    let unique = name;
    for (let n = 2; seen.has(unique); n += 1) unique = `${name}-${n}`;
    seen.add(unique);
    // pwd -P와 같은 목적: bomlens.sh --ui가 SBOM_UI_HOST_DIR을 resolve하는 것과
    // 맞춰, 심볼릭 링크로 고른 폴더도 실제 경로로 가드 상태 키를 만든다. 존재하지
    // 않거나(테스트 픽스처) 권한 문제로 resolve가 안 되면 원래 표기를 그대로 쓴다
    // (최선 노력 — 마운트 자체는 여전히 되므로 스캔을 막을 이유가 아니다).
    let host = trimmed;
    try {
      host = fs.realpathSync.native(trimmed);
    } catch {
      /* best-effort */
    }
    args.push("-v", `${host}:/scan-targets/${unique}:ro`);
    scanRoots += `/scan-targets/${unique}|${host}\n`;
  }
  if (scanRoots) args.push("-e", `SBOM_UI_SCAN_ROOTS=${scanRoots}`);
  return args;
}

// 사용자의 Maven, Gradle 설정 파일을 UI 컨테이너에 읽기 전용으로 붙이는 docker run 인자(순수 —
// 단위 테스트 가능). bomlens.sh의 경로 규칙과 같다: ~/.m2의 settings.xml과
// settings-security.xml은 /bomlens-settings/m2/ 아래로, ~/.gradle의 gradle.properties,
// init.gradle, init.gradle.kts와 init.d 폴더는 /bomlens-settings/gradle/ 아래로 붙인다.
// 실제로 있는 것만 붙인다(없는 파일을 -v로 주면 엔진이 빈 폴더를 만든다). 파일 내용은 읽지
// 않고 로그에도 쓰지 않는다. 형제 cdxgen 컨테이너는 --volumes-from으로 이 마운트를 물려받는다.
export const SETTINGS_TARGET = "/bomlens-settings";
export function settingsMountArgs({
  home = os.homedir(),
  isFile = (p) => fs.statSync(p, { throwIfNoEntry: false })?.isFile() === true,
  isDir = (p) => fs.statSync(p, { throwIfNoEntry: false })?.isDirectory() === true,
} = {}) {
  const base = String(home ?? "").trim();
  if (!base) return [];
  const args = [];
  const add = (source, target) => args.push("-v", `${source}:${SETTINGS_TARGET}/${target}:ro`);
  for (const name of ["settings.xml", "settings-security.xml"]) {
    const source = path.join(base, ".m2", name);
    if (isFile(source)) add(source, `m2/${name}`);
  }
  for (const name of ["gradle.properties", "init.gradle", "init.gradle.kts"]) {
    const source = path.join(base, ".gradle", name);
    if (isFile(source)) add(source, `gradle/${name}`);
  }
  const initDir = path.join(base, ".gradle", "init.d");
  if (isDir(initDir)) add(initDir, "gradle/init.d");
  return args;
}

// 사용자의 Maven 로컬 저장소를 UI 컨테이너에 읽기 전용으로 붙이는 docker run 인자(순수,
// 단위 테스트 가능). bomlens.sh의 maven_user_repository(source-detect.sh)와 같은 규칙이다.
// ~/.m2/settings.xml의 <localRepository>(주석 밖, ${user.home}은 홈으로 바꾼다)가 있으면
// 그 폴더를, 없으면 ~/.m2/repository를 쓴다. 다른 속성을 쓰거나 절대 경로가 아니면 추측하지
// 않는다. 폴더가 실제로 있을 때만 붙이고, BOMLENS_MAVEN_USER_REPOSITORY가 false나 0이면
// 붙이지 않는다. 형제 cdxgen 컨테이너는 --volumes-from으로 이 마운트를 물려받고,
// build-prep.sh가 Maven이 이 저장소를 읽기만 하도록 설정한다.
export const MAVEN_USER_REPOSITORY_TARGET = `${SETTINGS_TARGET}/m2/repository`;
export function mavenRepositoryMountArgs({
  home = os.homedir(),
  env = process.env,
  readFile = (p) => {
    try {
      return fs.readFileSync(p, "utf8");
    } catch {
      return null;
    }
  },
  isDir = (p) => fs.statSync(p, { throwIfNoEntry: false })?.isDirectory() === true,
} = {}) {
  if (["false", "0"].includes(String(env?.BOMLENS_MAVEN_USER_REPOSITORY ?? ""))) return [];
  const base = String(home ?? "").trim();
  if (!base) return [];
  let repo = path.join(base, ".m2", "repository");
  const settings = readFile(path.join(base, ".m2", "settings.xml"));
  if (typeof settings === "string") {
    const text = settings.replace(/<!--[\s\S]*?(-->|$)/g, "");
    const m = /<localRepository>([^<]*)<\/localRepository>/.exec(text);
    const value = m ? m[1].trim() : "";
    if (value) {
      const filled = value.split("${user.home}").join(base);
      if (filled.includes("${")) return [];
      if (!path.isAbsolute(filled) && !/^[A-Za-z]:[\\/]/.test(filled)) return [];
      repo = filled;
    }
  }
  if (!isDir(repo)) return [];
  return ["-v", `${repo}:${MAVEN_USER_REPOSITORY_TARGET}:ro`];
}

// 사용자의 Gradle 의존성 캐시(modules-2가 든 폴더, GRADLE_USER_HOME이 있으면 그 아래 caches,
// 없으면 ~/.gradle/caches)와 래퍼 배포본 폴더(wrapper/dists)를 읽기 전용으로 붙이는 docker run
// 인자(순수, 단위 테스트 가능). bomlens.sh의 gradle_user_cache_dirs와 같은 규칙이다. 있는 폴더만
// 붙이고, BOMLENS_GRADLE_USER_CACHE가 false 또는 0이면 아무것도 붙이지 않는다. 형제 cdxgen
// 컨테이너는 --volumes-from으로 물려받고, build-prep.sh가 Gradle 빌드일 때만 읽는다.
export const GRADLE_USER_CACHE_TARGET = "/bomlens-user-cache/gradle";
export const GRADLE_USER_WRAPPER_TARGET = "/bomlens-user-cache/gradle-wrapper";
export function gradleUserCacheArgs({
  home = os.homedir(),
  env = process.env,
  isDir = (p) => fs.statSync(p, { throwIfNoEntry: false })?.isDirectory() === true,
} = {}) {
  const optOut = String(env?.BOMLENS_GRADLE_USER_CACHE ?? "").trim();
  if (optOut === "false" || optOut === "0") return [];
  const gradleHome = String(env?.GRADLE_USER_HOME ?? "").trim() || (String(home ?? "").trim() && path.join(String(home).trim(), ".gradle"));
  if (!gradleHome || !path.isAbsolute(gradleHome)) return [];
  const args = [];
  const caches = path.join(gradleHome, "caches");
  if (isDir(path.join(caches, "modules-2"))) args.push("-v", `${caches}:${GRADLE_USER_CACHE_TARGET}:ro`);
  const dists = path.join(gradleHome, "wrapper", "dists");
  if (isDir(dists)) args.push("-v", `${dists}:${GRADLE_USER_WRAPPER_TARGET}:ro`);
  return args;
}

// Android SDK 이미지의 빌드 파일(Dockerfile만 든 폴더)을 UI 컨테이너에 읽기 전용으로 붙인다.
// 서버가 사용자 동의 뒤 호스트 Docker로 이미지를 만들 때 이 폴더를 빌드 컨텍스트로 쓴다.
// 폴더가 없으면(개발 실행에서 못 찾은 경우 등) 아무것도 붙이지 않고, 서버는 빌드 불가로 답한다.
export const ANDROID_BUILD_TARGET = "/opt/bomlens-android-build";

export function androidBuildArgs(dir, { exists = fs.existsSync } = {}) {
  const trimmed = String(dir ?? "").trim();
  if (!trimmed || !exists(path.join(trimmed, "Dockerfile"))) return [];
  return ["-v", `${trimmed}:${ANDROID_BUILD_TARGET}:ro`, "-e", `BOMLENS_ANDROID_BUILD_DIR=${ANDROID_BUILD_TARGET}`];
}

// 설치본의 레시피 폴더(/Applications 등)는 Docker Desktop과 Colima의 기본 공유 목록 밖일 수 있다.
// 그래서 시작할 때마다 사용자 데이터 폴더(홈 아래)로 최신 내용을 복사하고 그 사본을 붙인다.
// 복사에 실패하면 빈 문자열을 돌려줘 마운트만 생략한다(앱은 정상 시작, 빌드 기능만 꺼짐).
export function prepareAndroidBuildDir({
  source,
  destRoot,
  copy = (from, to) => fs.cpSync(from, to, { recursive: true, force: true, dereference: true }),
  remove = (target) => fs.rmSync(target, { recursive: true, force: true }),
  exists = fs.existsSync,
} = {}) {
  const from = String(source ?? "").trim();
  const root = String(destRoot ?? "").trim();
  if (!from || !root) return "";
  try {
    if (!exists(path.join(from, "Dockerfile"))) return "";
    const dest = path.join(root, "android-build");
    remove(dest);
    copy(from, dest);
    return dest;
  } catch {
    return "";
  }
}

// 설치본은 resources/docker/android, 개발 실행은 저장소의 docker/android에 있다.
export function defaultAndroidBuildDir({ resourcesPath = process.resourcesPath, packaged = false } = {}) {
  if (packaged && resourcesPath) return path.join(resourcesPath, "docker", "android");
  return path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "docker", "android");
}

// 호스트의 Docker 엔진을 컨테이너에 연결하는 마운트. UI 컨테이너가 언어별 cdxgen 이미지를
// 띄우려면 호스트 엔진에 접근해야 한다. Windows 명명 파이프(\\.\pipe\docker_engine)는 Docker
// Desktop만 특수처리하고 Rancher Desktop은 거부하므로(invalid volume name), 양쪽 모두 지원하고
// 컨테이너 엔트리포인트가 실제로 요구하는 유닉스 소켓을 쓴다. (bomlens-ui.bat과 동일하게 정렬)
function engineMount() {
  return "/var/run/docker.sock:/var/run/docker.sock";
}

// docker 호출. timeoutMs를 주면 그 안에 끝나지 않을 때 프로세스를 죽이고 code:-2로 돌려준다.
// 코드 규약: -1 = spawn 실패(바이너리 없음), -2 = 타임아웃. 둘을 구분해야 "Docker 미설치"와
// "데몬이 응답하지 않음"을 갈라 안내할 수 있다. 타임아웃이 없으면 방화벽에 걸린 데몬 호출이
// 살아있어 보이는 창에서 영원히 멈춘다.
export function run(cmd, args, { timeoutMs, ...opts } = {}) {
  return new Promise((resolve) => {
    const child = spawn(cmd, args, { stdio: ["ignore", "pipe", "pipe"], ...opts });
    let out = "";
    let err = "";
    let timer = null;
    // kill 이후에도 close가 뒤따라 오므로 resolve는 한 번만 유효하다(두 번째는 무시됨).
    const done = (result) => {
      if (timer) clearTimeout(timer);
      timer = null;
      resolve(result);
    };
    child.stdout?.on("data", (d) => (out += d.toString()));
    child.stderr?.on("data", (d) => (err += d.toString()));
    child.on("error", () => done({ code: -1, out, err }));
    child.on("close", (code) => done({ code: code ?? -1, out, err }));
    if (timeoutMs) {
      timer = setTimeout(() => {
        child.kill();
        done({ code: -2, out, err, timedOut: true });
      }, timeoutMs);
    }
  });
}

// PATH에 docker가 없을 때만 뒤져보는 알려진 설치 경로.
//
// 왜 필요한가: Rancher Desktop을 설치하면 PATH에 ~/.rd/bin이 추가되지만, 이미 떠 있던
// Explorer(그리고 거기서 실행된 앱)는 갱신된 PATH를 물려받지 못한다. 그러면 트레이에서
// 엔진이 멀쩡히 도는데도 앱은 "Docker가 설치되어 있지 않습니다"를 띄운다. macOS도 같은
// 문제가 있다 — GUI로 띄운 앱은 셸 PATH를 상속하지 않아 Homebrew/Colima의 docker를 못 본다.
//
// 순수 함수로 두어(exists/platform/env 주입) 단위 테스트가 실제 파일시스템에 의존하지 않게 한다.
export function resolveDockerBin({
  exists = fs.existsSync,
  platform = process.platform,
  env = process.env,
} = {}) {
  const join = (base, tail) => (base ? `${base}${tail}` : null);
  const candidates =
    platform === "win32"
      ? [
          join(env.ProgramFiles ?? "C:\\Program Files", "\\Docker\\Docker\\resources\\bin\\docker.exe"),
          // Rancher Desktop ships both a system-wide installer (Program Files) and
          // a per-user one (LOCALAPPDATA). Probe both — a machine-wide install is
          // the common case on managed corporate laptops.
          join(env.ProgramFiles ?? "C:\\Program Files", "\\Rancher Desktop\\resources\\resources\\win32\\bin\\docker.exe"),
          join(env.LOCALAPPDATA, "\\Programs\\Rancher Desktop\\resources\\resources\\win32\\bin\\docker.exe"),
          join(env.USERPROFILE, "\\.rd\\bin\\docker.exe"),
          join(env.ProgramData ?? "C:\\ProgramData", "\\chocolatey\\bin\\docker.exe"),
        ]
      : [
          "/usr/local/bin/docker",
          "/opt/homebrew/bin/docker",
          join(env.HOME, "/.rd/bin/docker"),
          join(env.HOME, "/.docker/bin/docker"),
        ];
  for (const candidate of candidates) {
    if (candidate && exists(candidate)) return candidate;
  }
  return null;
}

// 실제로 실행할 docker 명령. 기본값은 PATH의 "docker"이고, spawn이 ENOENT로 실패했을 때만
// (dockerStatus 안에서) 탐색 결과로 교체된다 — 미리 뒤지면 사용자의 진짜 PATH 항목을 가릴 수 있다.
let dockerBin = "docker";
export function currentDockerBin() {
  return dockerBin;
}
// Docker 재확인(FAILED_DOCKER 재시도) 시 캐시를 버린다. 앱을 켜 둔 채 Docker를 설치한
// 경우에도 복구되어야 한다.
export function resetDockerBin() {
  dockerBin = "docker";
}

export function findFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

// /capabilities는 200 + JSON을 반환하는 가벼운 엔드포인트라 readiness 신호로 적합하다.
// 기동 대기(UiContainer.start)와 로드 이후의 헬스 모니터(main.mjs)가 함께 쓴다.
export function ping(port) {
  return new Promise((resolve) => {
    const req = http.get(
      { host: "127.0.0.1", port, path: "/capabilities", timeout: 1500 },
      (res) => {
        res.resume();
        resolve(res.statusCode === 200);
      },
    );
    req.on("error", () => resolve(false));
    req.on("timeout", () => {
      req.destroy();
      resolve(false);
    });
  });
}

// Docker 설치/실행 상태를 점검한다. check-setup 도우미와 같은 항목.
// info는 콜드 스타트한 Docker Desktop이 정상적으로 ~15초까지 걸린다. 너무 조이면 건강한
// 노트북이 "엔진 미실행"으로 오분류되므로 넉넉히 잡는다.
const VERSION_TIMEOUT_MS = 10_000;
const INFO_TIMEOUT_MS = 20_000;
const QUICK_TIMEOUT_MS = 15_000;
const WSL_DOCKER_TIMEOUT_MS = 8_000;

// Windows 전용: 네이티브 docker.exe를 끝내 못 찾았을 때, WSL2 배포판 안에는 Docker(docker-ce
// 등)가 떠 있는지 확인한다. 데스크톱 앱은 이 조합을 지원하지 않는다 — engineMount()가 붙이는
// 마운트는 Windows 쪽에 나와 있는 유닉스 소켓/명명 파이프를 전제하는데, WSL2 안의 docker-ce는
// 그걸 Windows 쪽에 내놓지 않는다. 그래도 "설치 안 됨"과 "WSL2에는 있지만 이 앱은 못 씀"은
// 사용자에게 완전히 다른 다음 행동을 요구하므로 구분해서 돌려준다.
// run/resolveDockerBin/자기 자신을 주입받아, 실제 프로세스를 띄우지 않고도 단위 테스트할 수
// 있게 한다(resolveDockerBin과 같은 원칙).
export async function detectWsl2Docker({ runImpl = run, platform = process.platform } = {}) {
  if (platform !== "win32") return false;
  const r = await runImpl("wsl.exe", ["--", "docker", "info"], { timeoutMs: WSL_DOCKER_TIMEOUT_MS });
  return r.code === 0;
}

export async function dockerStatus({
  runImpl = run,
  resolveDockerBinImpl = resolveDockerBin,
  detectWsl2DockerImpl = detectWsl2Docker,
} = {}) {
  let version = await runImpl(dockerBin, ["version"], { timeoutMs: VERSION_TIMEOUT_MS });
  // 바이너리를 못 찾은 것(-1)뿐 아니라, 찾긴 했는데 그 실행이 실패한 경우(예: 설치된 docker.exe가
  // 있지만 엔진이 꺼져 있어 명명 파이프에 못 붙는 경우, Windows에서는 이게 타임아웃이 아니라
  // 수 초 안에 code 1로 끝난다)에도 알려진 설치 경로를 한 번 더 뒤진다. 안 그러면 "PATH의
  // docker"는 못 찾았지만 Rancher Desktop/Docker Desktop은 설치돼 있는 흔한 경우를 "미설치"로
  // 오분류해 이미 설치한 걸 또 설치하라고 안내하게 된다.
  if (version.code !== 0 && !version.timedOut && dockerBin === "docker") {
    const probed = resolveDockerBinImpl();
    if (probed) {
      dockerBin = probed;
      version = await runImpl(dockerBin, ["version"], { timeoutMs: VERSION_TIMEOUT_MS });
    }
  }
  // 타임아웃은 "바이너리는 있는데 데몬이 응답하지 않는" 상태다. 미설치로 오분류하면
  // 사용자에게 엉뚱한 설치 안내를 띄우게 된다.
  if (version.timedOut) return { installed: true, running: false };
  // -1은 위 재탐색까지 마친 뒤에도 spawn 자체가 실패했다는 뜻 — 정말 못 찾은 것이다. 그 밖의
  // 0이 아닌 코드는 docker 바이너리는 실행됐지만(설치는 돼 있지만) 엔진에 못 붙었다는 뜻이므로
  // "미설치"가 아니라 "미실행"이다.
  if (version.code === -1) {
    // 네이티브로는 못 찾았다 — WSL2 안에 있는지 마지막으로 확인해서 "설치 안내"와
    // "이 앱은 WSL2를 못 씁니다" 안내를 갈라 준다.
    const wsl2Only = await detectWsl2DockerImpl({ runImpl });
    return { installed: false, running: false, wsl2Only };
  }
  if (version.code !== 0) return { installed: true, running: false };
  const info = await runImpl(dockerBin, ["info"], { timeoutMs: INFO_TIMEOUT_MS });
  return { installed: true, running: info.code === 0 };
}

export async function imagePresent(image = DEFAULT_IMAGE) {
  const r = await run(dockerBin, ["image", "inspect", image], { timeoutMs: QUICK_TIMEOUT_MS });
  return r.code === 0;
}

// 실패 원인 분류를 위해 보관하는 출력 꼬리 길이. 전체 pull 로그는 수 MB가 될 수 있다.
const PULL_LOG_TAIL = 4096;

// 이미지가 이미 로컬에 있을 때 백그라운드로 최신 여부를 확인하는 stall 타임아웃.
// `:latest` 태그는 한 번 pull하면 로컬 이미지 존재만으로 기동을 계속하는 경로를 타므로,
// 그 뒤로 registry가 새 버전을 내놓아도 이 앱은 그 사실을 영영 모른다(다음 pull이
// 트리거될 일이 없다). 이 값으로 짧게 pullImage를 다시 호출해 그걸 메운다: 이미 최신이면
// "Status: Image is up to date"만 찍히고 몇 초 안에 끝나고, 오프라인이면 첫 응답도 못
// 받아 이 시간 안에 조용히 포기한다. 실제로 새 레이어가 오기 시작하면 pullImage의 stall
// 타이머가 매 출력 줄마다 갱신되므로, 이 짧은 값이 진행 중인 다운로드를 끊지는 않는다.
export const BACKGROUND_REFRESH_STALL_MS = 12_000;

// 첫 실행이면 이미지를 받는다. 진행 줄을 onProgress로 흘려보내 창에 표시할 수 있게 한다.
//
// 타임아웃은 절대시간이 아니라 "정체(stall)" 기준이다 — 행사장 Wi-Fi에서는 큰 pull이
// 정당하게 20분을 넘길 수 있어(AI 모델 이미지 3.5GB, cdxgen 올인원 4.35GB) 절대 상한은
// 멀쩡한 다운로드를 죽인다. 대신 출력이 완전히
// 멎으면(방화벽에 걸린 half-open 연결) 그때 끊는다. maxMs는 폭주 방지용 최후 상한.
//
// 반환: { ok, reason, log } — reason은 실패했을 때만 의미가 있다("timeout" | "exit").
// (예전에는 boolean을 돌려줬다. 호출부에서 truthy 검사로 착각하지 않도록 주의.)
export function pullImage(
  image = DEFAULT_IMAGE,
  onProgress = () => {},
  { stallMs = 150_000, maxMs = 45 * 60_000 } = {},
) {
  return new Promise((resolve) => {
    const child = spawn(dockerBin, ["pull", image], { stdio: ["ignore", "pipe", "pipe"] });
    let log = "";
    let stallTimer = null;
    let maxTimer = null;
    let settled = false;

    const finish = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(stallTimer);
      clearTimeout(maxTimer);
      resolve(result);
    };
    const kick = () => {
      clearTimeout(stallTimer);
      stallTimer = setTimeout(() => {
        child.kill();
        finish({ ok: false, reason: "timeout", log });
      }, stallMs);
    };

    const emit = (buf) => {
      const text = buf.toString();
      // 원인 분류용으로 꼬리만 남긴다(classifyPullFailure가 읽는다).
      log = (log + text).slice(-PULL_LOG_TAIL);
      kick();
      text
        .split(/\r?\n/)
        .filter(Boolean)
        .forEach((line) => onProgress(line));
    };

    child.stdout.on("data", emit);
    child.stderr.on("data", emit);
    child.on("error", () => finish({ ok: false, reason: "exit", log }));
    child.on("close", (code) => finish({ ok: code === 0, reason: "exit", log }));

    kick();
    maxTimer = setTimeout(() => {
      child.kill();
      finish({ ok: false, reason: "timeout", log });
    }, maxMs);
  });
}

// 이전 실행이 남긴 고아 UI 컨테이너를 정리한다(DESKTOP_LABEL 기준). excludeId가 주어지면
// 그 컨테이너(현재 실행분)는 남긴다. docker ps는 짧은 ID를, run -d는 전체 ID를 돌려주므로
// 접두 일치로 비교한다. Docker 오류는 조용히 0을 반환한다(정리는 최선 노력이면 충분).
export async function cleanupOrphans({ runImpl = run, excludeId = null } = {}) {
  const r = await runImpl(dockerBin, ["ps", "-q", "--filter", `label=${DESKTOP_LABEL}`], {
    timeoutMs: QUICK_TIMEOUT_MS,
  });
  if (r.code !== 0) return 0;
  const ids = r.out
    .split(/\r?\n/)
    .map((id) => id.trim())
    .filter(Boolean)
    .filter((id) => !(excludeId && (excludeId.startsWith(id) || id.startsWith(excludeId))));
  for (const id of ids) {
    await runImpl(dockerBin, ["stop", "-t", "3", id], { timeoutMs: QUICK_TIMEOUT_MS });
  }
  return ids.length;
}

export class UiContainer {
  constructor({
    image = DEFAULT_IMAGE,
    hostPort,
    outputDir = defaultOutputDir(),
    guardStateDir = defaultGuardStateDir(),
    firmwareImage = FIRMWARE_IMAGE,
    aibomImage = AIBOM_IMAGE,
    deepCveImage = DEEP_CVE_IMAGE,
    scanMounts = [],
    androidBuildDir = "",
  } = {}) {
    this.image = image;
    this.hostPort = hostPort;
    this.outputDir = outputDir;
    this.guardStateDir = guardStateDir;
    this.firmwareImage = firmwareImage;
    this.aibomImage = aibomImage;
    this.deepCveImage = deepCveImage;
    this.scanMounts = scanMounts;
    this.androidBuildDir = androidBuildDir;
    this.id = null;
  }

  // 컨테이너를 detached로 띄우고 /capabilities가 200이 될 때까지 기다린다.
  async start({ timeoutMs = 60000 } = {}) {
    const name = `sbom-ui-${this.hostPort}`;
    const hostDir = resolveHostDir(this.outputDir);
    // 출력 폴더와 같은 방식으로 실제 경로로 바꾼다. 상태 폴더가 출력 폴더 안에 있을 때
    // entrypoint.sh가 두 경로를 비교해 빌드 컨테이너에서 가릴 수 있어야 한다.
    const guardStateDir = resolveHostDir(this.guardStateDir);
    // 스캔 모드 기록 폴더를 이 사용자 권한으로 미리 만든다. 명령줄 스캔도 같은 폴더에
    // 기록을 남길 수 있어야 한다(scripts/bomlens.sh record_run_mode). 실패해도 진행한다.
    try {
      fs.mkdirSync(path.join(guardStateDir, "run-records"), { recursive: true });
    } catch {
      // 서버가 시작할 때 다시 만든다.
    }
    const args = [
      "run",
      "-d",
      "--rm",
      "--name",
      name,
      "--label",
      DESKTOP_LABEL,
      "-p",
      // 데스크톱 앱은 이 기기에서만 UI를 연다. 컨테이너가 엔진 소켓을 쥐고
      // 있으므로 루프백에만 게시해 같은 네트워크의 다른 기기에서 닿지 않게 한다.
      `127.0.0.1:${this.hostPort}:8080`,
      "-v",
      `${hostDir}:/src`,
      "-v",
      `${hostDir}:/host-output`,
      // 추가 스캔 대상 폴더(읽기 전용) — 웹 UI의 "디렉터리 경로" 입력 선택지가 된다.
      ...scanMountArgs(this.scanMounts),
      ...androidBuildArgs(this.androidBuildDir),
      // 사용자의 Maven, Gradle 설정(읽기 전용). 있는 파일만 붙는다.
      ...settingsMountArgs(),
      // 사용자의 Maven 로컬 저장소(읽기 전용). 폴더가 있을 때만 붙는다.
      ...mavenRepositoryMountArgs(),
      // 사용자의 Gradle 캐시와 래퍼 배포본(읽기 전용). 있는 폴더만 붙는다.
      ...gradleUserCacheArgs(),
      "-v",
      engineMount(),
      // 5-P PR 2: entrypoint.sh가 이 경로에서 이전 실행의 가드 기록을 찾는다.
      "-v",
      `${guardStateDir}:/bomlens-state`,
      "-e",
      "MODE=UI",
      "-e",
      "UI_PORT=8080",
      "-e",
      `SBOM_UI_HOST_DIR=${hostDir}`,
      // Sibling-image refs for firmware / AI-model scans (server.py launches
      // these via the host socket when the input type needs them).
      ...imageEnvArgs({
        SBOM_FIRMWARE_IMAGE: this.firmwareImage,
        SBOM_AIBOM_IMAGE: this.aibomImage,
        SBOM_DEEP_CVE_IMAGE: this.deepCveImage,
      }),
      // A registry mirror for the source scans' cdxgen images, by name only:
      // docker takes the value from this process's environment, if set.
      "-e",
      "CDXGEN_IMAGE_PREFIX",
      "-e",
      "CDXGEN_JAVA_IMAGE",
      ...extraCaArgs(),
      ...proxyEnvArgs(),
      // How the source scans fetch a cdxgen Java image for a rerun (never,
      // missing or always), by name only, as the CLI passes it.
      "-e",
      "SBOM_PULL",
      // Switches off fetching matched original files; by name, as the CLI passes it.
      "-e",
      "BOMLENS_FETCH_ORIGINALS",
      // The match service's address and key, by name only, as the CLI passes them.
      "-e",
      "SCANOSS_API_URL",
      "-e",
      "SCANOSS_API_KEY",
      // The local match engine of a scan with vendored identification: off, or the engine image.
      "-e",
      "BOMLENS_MATCH_ENGINE",
      "-e",
      "BOMLENS_MATCH_ENGINE_IMAGE",
      this.image,
    ];
    const r = await run(dockerBin, args);
    if (r.code !== 0) {
      throw new ContainerError(CONTAINER_ERR.RUN_FAILED, r.err.trim() || r.out.trim());
    }
    this.id = r.out.trim().split(/\r?\n/).pop();

    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (await ping(this.hostPort)) return this.hostPort;
      if (!(await this.alive())) throw new ContainerError(CONTAINER_ERR.EXITED_EARLY);
      await sleep(300);
    }
    await this.stop();
    throw new ContainerError(CONTAINER_ERR.NOT_READY, String(timeoutMs));
  }

  async alive() {
    if (!this.id) return false;
    const r = await run(dockerBin, ["inspect", "-f", "{{.State.Running}}", this.id], {
      timeoutMs: QUICK_TIMEOUT_MS,
    });
    return r.code === 0 && r.out.trim() === "true";
  }

  // 컨테이너 정리. --rm이므로 stop이면 제거까지 된다. 고아 방지로 멱등하게.
  async stop() {
    const id = this.id;
    this.id = null;
    if (!id) return;
    // 웹 서버가 로컬 엔진을 치우는 시간. docker stop은 컨테이너가 끝나는 즉시 돌아온다.
    await run(dockerBin, ["stop", "-t", "10", id]);
  }
}
