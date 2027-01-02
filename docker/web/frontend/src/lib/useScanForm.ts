// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

/**
 * Scan-form state and submit logic, extracted so the classic single-column
 * ScanForm and the new two-pane NewScan share one source of truth (validation,
 * upload, git-cred stash, ANALYZE forcing, vendored gating). UI-only; the
 * components render it.
 */
import { type Dispatch, type SetStateAction, useEffect, useRef, useState } from "react";

import {
  CONFORMANCE_PROFILES,
  describeUploadError,
  formSourceOf,
  getProjectInfo,
  scanExists,
  stashGitCred,
  uploadFile,
  type Capabilities,
  type CdxSpecVersion,
  type ConformanceProfile,
  type ScanConfig,
  type ScanParams,
  type SourceType,
  type UploadErrorInfo,
  type UploadKind,
  type UsageContext,
} from "@/lib/api";
import {
  buildsTheFolder,
  buildToolToSend,
  hasBothBuildTools,
  normalizeBuildTool,
  type BuildTool,
} from "@/lib/buildTool";
import i18n from "@/lib/i18n";
import { formConformanceProfile } from "@/lib/conformance";
import { hasOutboundLicenseField } from "@/lib/licenses";
import { reachabilityOffered } from "@/lib/reachability";
import {
  type FolderInfo,
  buildAdvisory,
  mergedProjects,
  parseSbomIdentity,
  pickVersion,
  suggestIdentity,
} from "@/lib/scanDefaults";
import { chooseInitialRoot, effectiveScanRoot, rememberScanRoot } from "@/lib/scanTargetMemory";

export const UPLOAD_KIND: Partial<Record<SourceType, UploadKind>> = {
  "zip-upload": "zip",
  "package-upload": "package",
  "sbom-upload": "sbom",
  "firmware-upload": "firmware",
  "model-upload": "model",
};

export const ACCEPT: Record<UploadKind, string> = {
  zip: ".zip,.tar.gz,.tgz,.tar.bz2,.tar.xz,.tar",
  package: ".jar,.war,.ear,.deb,.rpm,.whl,.exe,.msi,.dmg",
  sbom: ".json,.xml,.spdx,.cdx.json,.spdx.json,.spdx.tar.zst",
  firmware:
    ".bin,.img,.squashfs,.sqsh,.ubi,.ubifs,.trx,.chk,.fw,.rom,.dlf,.bix," +
    ".gz,.tgz,.tar,.xz,.bz2,.lzma,.zst,.zip,.img.gz,.tar.gz",
  model: ".gguf,.safetensors,.pt,.pth,.ckpt,.pkl,.pickle,.onnx,.npz,.npy",
  declaration: ".json",
};

/** Free-text inputs: the single `target` field, with per-source i18n keys. */
export const TEXT_INPUT: Partial<
  Record<SourceType, { label: string; placeholder: string; hint: string }>
> = {
  "git-url": { label: "source.gitUrl", placeholder: "source.gitPlaceholder", hint: "source.gitHint" },
  "docker-image": { label: "source.dockerImage", placeholder: "source.dockerPlaceholder", hint: "source.dockerHint" },
  "rootfs-dir": { label: "source.rootfsDir", placeholder: "source.rootfsPlaceholder", hint: "source.rootfsHint" },
  "ai-model": { label: "source.aiModel", placeholder: "source.aiModelPlaceholder", hint: "source.aiModelHint" },
};

/** The "scan as source" choice a re-scan starts with: the one the earlier scan
 *  recorded, off for a scan that did not record it. */
export function asSourceFromConfig(config?: { asSource?: boolean } | null): boolean {
  return config?.asSource === true;
}

/** Whether the request keeps a root-filesystem-shaped folder as a source scan:
 *  only when the folder is offered the deep scan, that is on, and the choice is
 *  made. Sent as true or left out, so a scan that does not use it is unchanged. */
export function asSourceToSend(
  showDeepSource: boolean,
  deepSource: boolean,
  asSource: boolean,
): true | undefined {
  return showDeepSource && deepSource && asSource ? true : undefined;
}

/** Rootfs-dir target to submit: with a mounted scan root selected, `target`
 *  is an optional subpath inside it and the result is the absolute container
 *  path (the server allow-lists the root); without one, `target` passes
 *  through (a path relative to /src). */
export function composeRootfsTarget(scanRoot: string, target: string): string {
  if (!scanRoot) return target.trim();
  // "." (or "./") names the added folder itself.
  const sub = target.trim().replace(/^(?:\/|\.\/)+/, "").replace(/^\.$/, "");
  return sub ? `${scanRoot}/${sub}` : scanRoot;
}

/** The same rule the server applies to a branch, tag or commit (git_ref). */
export function isValidGitRef(ref: string): boolean {
  return /^[A-Za-z0-9][A-Za-z0-9._/@+-]{0,199}$/.test(ref) && !ref.includes("..");
}

/** The same rule the server applies to an excluded path: relative to the scanned
 *  folder, no "..", no glob characters, no backslash. */
export function isValidExcludePath(path: string): boolean {
  return (
    !path.startsWith("/") &&
    !path.includes("\\") &&
    !/[*?[\u0000-\u001f]/.test(path) &&
    !path.split("/").includes("..") &&
    path !== "."
  );
}

/** Per-field validation errors; values are i18n keys for the inline message.
 *  Keys double as the input element ids, so the first invalid field can be
 *  focused directly on a failed submit. */
export interface FieldErrors {
  project?: string;
  version?: string;
  target?: string;
  gitRef?: string;
  exclude?: string;
  file?: string;
  uploadUrl?: string;
  uploadToken?: string;
  truscaProjectId?: string;
}

const FIELD_ORDER: Array<keyof FieldErrors> = [
  "project", "version", "target", "gitRef", "exclude", "file", "uploadUrl", "uploadToken", "truscaProjectId",
];

/** What the form asks before a scan starts: sub-projects that would be merged
 *  into one SBOM, and a finished scan of the same name that would be replaced. */
export interface StartConfirm {
  merged: string[];
  overwrite: boolean;
}

export interface OptionToggle {
  key: string;
  value: boolean;
  set: Dispatch<SetStateAction<boolean>>;
  forced?: boolean;
}

export function useScanForm({
  running,
  capabilities,
  onRun,
  initialConfig,
}: {
  running: boolean;
  capabilities: Capabilities;
  onRun: (params: ScanParams) => void;
  /**
   * Seed the form from a finished scan's config (the "Re-scan" flow). Read once,
   * at mount, via the lazy state initializers, so later changes to the prop
   * never reset the user's edits. Credentials (git/SCANOSS token) and the file
   * are deliberately not seeded — they aren't in the config and must be
   * re-supplied. Absent for an ordinary (blank) new scan.
   */
  initialConfig?: ScanConfig | null;
}) {
  const [project, setProjectRaw] = useState(() => initialConfig?.project ?? "");
  const [version, setVersionRaw] = useState(() => initialConfig?.version ?? "");
  // Dirty = the user (or a re-scan seed) owns the field, so the source-based
  // autofill below must never overwrite it. A re-scan (`initialConfig`) starts
  // dirty: the seeded identity is deliberate, not a suggestion to replace.
  const [projectDirty, setProjectDirty] = useState(() => Boolean(initialConfig));
  const [versionDirty, setVersionDirty] = useState(() => Boolean(initialConfig));
  // A re-scan seeds the input the scan came from. `formSourceOf` maps what a
  // scan turned out to be (a Yocto build directory) back to the input the form
  // offers (the folder that was picked), so the seeded form is one the user can
  // see, edit and submit.
  const [source, setSource] = useState<SourceType>(() =>
    initialConfig
      ? formSourceOf(initialConfig.source)
      : capabilities.launchIsOutput
        ? "rootfs-dir"
        : "current-dir",
  );
  const [target, setTargetRaw] = useState(() => initialConfig?.target ?? "");
  // Set once the user picks a source or a folder, so the defaults that depend on
  // what the server reports never override a choice.
  const userChoseRef = useRef(Boolean(initialConfig));
  // A question waiting for an answer before the scan starts.
  const [confirm, setConfirm] = useState<StartConfirm | null>(null);
  // What the folder to scan says about itself (its version, projects inside it).
  const [projectInfo, setProjectInfo] = useState<FolderInfo | null>(null);
  // Extra --mount scan targets (capabilities.scanRoots): the rootfs-dir input
  // offers them as base locations. "" = the /src launch folder (classic
  // behavior). A re-scan seeds the *full* container path into `target`
  // instead — safe_scan_dir accepts it as-is, so no root matching is needed.
  const [scanRoot, setScanRootRaw] = useState("");
  const [gitToken, setGitToken] = useState("");
  const [gitRef, setGitRefRaw] = useState(() => initialConfig?.gitRef ?? "");
  // One path per line; a re-scan fills it from the earlier scan.
  const [exclude, setExcludeRaw] = useState(() => (initialConfig?.exclude ?? []).join("\n"));
  const [file, setFileRaw] = useState<File | null>(null);
  const [notice, setNotice] = useState(() => initialConfig?.notice ?? true);
  const [security, setSecurity] = useState(() => initialConfig?.security ?? true);
  const [deepLicense, setDeepLicense] = useState(
    () => initialConfig?.deepLicense ?? false,
  );
  const [identifyVendored, setIdentifyVendored] = useState(
    () => initialConfig?.identifyVendored ?? false,
  );
  const [matchPartial, setMatchPartial] = useState(
    () => initialConfig?.matchPartial ?? false,
  );
  const [resolveModels, setResolveModels] = useState(
    () => initialConfig?.resolveModels ?? false,
  );
  // Picked scan-target folder only: resolve transitive dependencies with a real
  // build (cdxgen), like the current folder does, instead of the shallow syft
  // directory scan. Default on — it is the point of scanning a project folder.
  const [deepSource, setDeepSource] = useState(true);
  // A picked folder that looks like a root filesystem is scanned as one even with
  // the switch above on. This keeps the source scan for a repository shaped like
  // one (the command line's --as-source).
  const [asSource, setAsSource] = useState(() => asSourceFromConfig(initialConfig));
  // Byte-stable (reproducible) output: identical SBOM when the same input is
  // re-scanned, so it can be diffed/checksummed.
  // Read a lock file that covers the tree instead of building (on by default; off
  // is the CLI's --detection build). Seeded from a re-scan's recorded choice.
  const [readLockFile, setReadLockFile] = useState(
    () => initialConfig?.detection !== "build",
  );
  // Maven or Gradle for a folder that has both build files (--build-tool).
  const [buildTool, setBuildTool] = useState<BuildTool>(() =>
    normalizeBuildTool(initialConfig?.buildTool),
  );
  const [byteStable, setByteStable] = useState(
    () => initialConfig?.byteStable ?? false,
  );
  const [analyzeCpeIndex, setAnalyzeCpeIndex] = useState(
    () => initialConfig?.analyzeCpeIndex ?? false,
  );
  // Read sbom-declared.cdx.json at the root of the scanned folder (on by
  // default; off is the CLI's --no-components). Seeded from a re-scan.
  const [readDeclared, setReadDeclared] = useState(
    () => initialConfig?.noComponents !== true,
  );
  // Outbound license (SPDX id) switching the license-conflict check on. Free
  // text, since any SPDX id is valid; empty simply leaves the check off.
  const [outboundLicense, setOutboundLicense] = useState(
    () => initialConfig?.license ?? "",
  );
  // SBOM author (CycloneDX metadata.authors): the organisation or person
  // running this scan. Free text; empty leaves the SBOM without one.
  const [sbomAuthor, setSbomAuthor] = useState(
    () => initialConfig?.sbomAuthor ?? "",
  );
  // Product supplier (CycloneDX metadata.component.supplier), written as
  // "Name <https://url>" or "Name <email>". Free text; empty leaves it out.
  const [supplier, setSupplier] = useState(
    () => initialConfig?.supplier ?? "",
  );
  // CycloneDX version of the SBOM (--spec-version). A re-scan keeps the
  // version the earlier scan wrote; anything unrecognized falls back to 1.6.
  const [specVersion, setSpecVersion] = useState<CdxSpecVersion>(() =>
    initialConfig?.specVersion === "1.7" ? "1.7" : "1.6",
  );
  // Optional upload of the generated SBOM to Dependency-Track or TRUSCA. The
  // server URL and token are never persisted (not in the re-scan sidecar), so a
  // re-scan always starts with upload off and the fields blank.
  const [uploadEnabled, setUploadEnabled] = useState(false);
  const [uploadTarget, setUploadTarget] = useState<"dependency-track" | "trusca">(
    "dependency-track",
  );
  const [uploadUrl, setUploadUrlRaw] = useState("");
  const [uploadToken, setUploadTokenRaw] = useState("");
  const [truscaProjectId, setTruscaProjectIdRaw] = useState("");
  // AI-model only: the intended usage the assessment grades against.
  // "" = unspecified (the default) — the scan request then omits it.
  const [usage, setUsage] = useState<UsageContext | "">("");
  // SBOM-upload only: opt in to deep CVE matching (NVD-only advisories for older
  // Maven libraries). Runs grype in this image or via the deep-cve sibling.
  const [deepCve, setDeepCve] = useState(
    () => initialConfig?.deepCve ?? false,
  );
  // Go reachability (govulncheck): opt-in, it reads the Go vulnerability
  // database online. Offered for a source tree or an uploaded executable.
  const [reachability, setReachability] = useState(
    () => initialConfig?.reachability ?? false,
  );
  const [scanossToken, setScanossToken] = useState("");
  const [errors, setErrors] = useState<FieldErrors>({});
  const [uploadError, setUploadError] = useState<UploadErrorInfo | null>(null);
  const [uploading, setUploading] = useState(false);
  // Asking whether a scan of the same name exists, before the scan starts.
  const [checking, setChecking] = useState(false);
  // Percentage of the chosen file that has reached the server, or null when no
  // upload is in flight. Only the file upload reports this; the credential
  // stashes below are a few bytes and finish before a bar would be seen.
  const [uploadPercent, setUploadPercent] = useState<number | null>(null);

  /** Typing into a field resolves its inline error immediately. */
  const clearError = (k: keyof FieldErrors) =>
    setErrors((prev) => {
      if (!(k in prev)) return prev;
      const next = { ...prev };
      delete next[k];
      return next;
    });

  const uploadKind = UPLOAD_KIND[source];
  const textInput = TEXT_INPUT[source];
  const isText = textInput !== undefined;
  const scanRoots = capabilities.scanRoots ?? [];
  // With a mounted scan root selected, `target` becomes an optional subpath
  // inside it (empty = scan the whole mount); the submitted target is the
  // absolute container path the server allow-lists.
  // The location on screen: the select shows its first entry when the stored
  // choice is not one it offers, so the same fallback is what is sent.
  const shownScanRoot = effectiveScanRoot(
    scanRoot, scanRoots, capabilities.launchIsOutput !== true,
  );
  const activeScanRoot = source === "rootfs-dir" ? shownScanRoot : "";
  const activeScanRootHost =
    scanRoots.find((r) => r.path === activeScanRoot)?.hostPath ?? "";
  // A picked scan-target folder can be scanned deep (cdxgen build → transitive
  // resolution) instead of shallow (syft dir). Offered only when such a root is
  // selected; when on, the form submits "scan-target-src" in place of the
  // rootfs-dir source. The target composition (root + optional subpath) is
  // identical, so only the source string changes.
  // A sub-folder typed under the launch folder is offered the same, as is any
  // folder of an added root.
  const showDeepSource =
    activeScanRoot !== "" || (source === "rootfs-dir" && target.trim() !== "");
  const effectiveSource: SourceType =
    showDeepSource && deepSource ? "scan-target-src" : source;
  const isAnalyze = source === "sbom-upload";
  // Conformance profile. Defaults to skt-submission for a document under
  // review (ANALYZE) and default for a generated SBOM, following the input
  // chosen now, unless the user picks one or a re-scan seeds an explicit choice. A named profile (not a boolean) so a later addition
  // (an EU CRA profile, say) is a third option, not a contract rewrite.
  const [conformanceChoice, setConformanceProfile] = useState<ConformanceProfile | null>(
    () => {
      const seeded = initialConfig?.conformanceProfile;
      if (seeded && (CONFORMANCE_PROFILES as string[]).includes(seeded)) {
        return seeded as ConformanceProfile;
      }
      return null;
    },
  );
  const conformanceProfile = formConformanceProfile(conformanceChoice, isAnalyze);
  // AI-model scans have no source tree and no package CVEs, so the security
  // report (Trivy → 0 results) and deep-license (needs /src) don't apply. True
  // of both AI inputs: the model named on HuggingFace and the model file read
  // from its own header.
  const isAiModel = source === "ai-model" || source === "model-upload" || source === "ai-declare";
  const isFirmware = source === "firmware-upload";
  // Vendored-OSS identification only applies to a scanned source tree.
  const isSourceScan =
    source === "current-dir" || source === "git-url" || source === "zip-upload";
  // Excluded paths need a source tree, like the vendored-code scan.
  const showExclude = isSourceScan || effectiveSource === "scan-target-src";
  const showVendored = Boolean(capabilities.scanoss) && isSourceScan;
  // The hub lookup reads the models the source references, so source scans only.
  const showResolveModels = isSourceScan;
  // Deep license (ScanCode) needs a source tree too, so like SCANOSS it only
  // applies to source scans — not Docker images, SBOM uploads, firmware or AI
  // models, where there is nothing to scan and the toggle would be a no-op.
  // Also gated on the running image actually having scancode: unlike
  // firmware/aibom/deep-cve there is no sibling image to fall back on, so a
  // false here means the toggle would silently do nothing (BL-ADV-020) —
  // hide it instead of offering a control that can't act.
  const showDeepLicense = isSourceScan && Boolean(capabilities.deepLicense);
  // Reproducible output applies to any generated SBOM. It is a near no-op for a
  // supplier SBOM we only analyze, and for an AI model, so hide it there.
  const showByteStable = !isAnalyze && !isAiModel;
  // The CPE index match is for a submitted SBOM only (--analyze-cpe-index).
  const showAnalyzeCpeIndex = isAnalyze;
  // Only a source tree has a lock file to read in place of a build.
  const buildsFolder = buildsTheFolder(source, effectiveSource);
  const showDetection = buildsFolder;
  // Offered only when the chosen folder holds both pom.xml and build.gradle(.kts).
  const showBuildTool = buildsFolder && hasBothBuildTools(projectInfo?.buildTools);
  const advisory = buildsFolder ? buildAdvisory(projectInfo) : null;
  // A declaration file sits at the root of a source tree, or of a Yocto build
  // directory picked with the folder input (the server reads it there).
  const showReadDeclared =
    isSourceScan || effectiveSource === "scan-target-src" || source === "rootfs-dir";
  // A plain directory scan acts on it only when the folder turns out to be a
  // Yocto build directory, which is not known before the scan, so turning it
  // off there does not count as a changed option.
  const readDeclaredChanged =
    showReadDeclared && !readDeclared && effectiveSource !== "rootfs-dir";
  // A received SBOM carries its supplier's own root license and an AI model has
  // no outbound license of ours, so the field is offered only where we generate
  // the SBOM and therefore own what it ships under.
  const showOutboundLicense = hasOutboundLicenseField(source);
  // Unlike outbound license, this applies to AI-model scans too (docmeta stamps
  // BINARY/FIRMWARE/MODELFILE/SOURCE/POSTPROCESS/ROOTFS/IMAGE/AIBOM/DATASET/
  // MERGE alike, see entrypoint.sh). Hidden only for ANALYZE: that mode
  // converts a document someone else authored, and stamping our own name on it
  // would misattribute it (entrypoint.sh's own reason for excluding ANALYZE).
  const showSbomAuthor = !isAnalyze;
  // Same rule as the SBOM author: ANALYZE keeps the received SBOM's supplier.
  const showSupplier = !isAnalyze;
  // Same rule as the SBOM author: ANALYZE delivers the supplier's document at
  // the version they wrote it in.
  const showSpecVersion = !isAnalyze;
  // The SKT submission profile tightens the same conformance report every
  // other SBOM/document scan already gets, so it applies wherever that report
  // does; an AI model is graded against the separate G7 profile instead.
  const showConformanceProfile = !isAiModel;
  // Deep CVE matching (grype's NVD-CPE matcher) applies to any scan that
  // produces or reads a package SBOM — firmware and AI models have neither
  // package purls nor a security report to extend, so it's hidden there. Also
  // gated on this environment being able to run it (grype in-image or the
  // deep-cve sibling).
  const showDeepCve = !isFirmware && !isAiModel && Boolean(capabilities.deepCve);
  // Deep CVE's extra matching pass is only useful alongside the security
  // report it extends, and the server's --deep-cve flag itself implies
  // GENERATE_SECURITY=true — so turning deep CVE on forces security on too.
  const deepCveOn = showDeepCve && deepCve;
  // Go reachability reads a Go source tree (SOURCE: the current folder, a git
  // URL, an archive, a picked folder scanned deep) or a Go executable (BINARY:
  // an uploaded package). A wheel or an installer upload does not end up as
  // BINARY, but the scanner then records the step as unused, nothing more.
  // Gated on govulncheck being in this image.
  const showReachability = reachabilityOffered(source, effectiveSource, capabilities.reachability);
  // The judgements mark rows of the security report, so like deep CVE it turns
  // that report on.
  const reachabilityOn = showReachability && reachability;
  const securityForced = isAnalyze || deepCveOn || reachabilityOn;
  const showScanOptions =
    showDeepLicense || showVendored || showResolveModels || showByteStable || showDeepCve || showReachability || showAnalyzeCpeIndex ||
    showDetection || showReadDeclared;
  const showFormatOptions =
    showOutboundLicense || showSbomAuthor || showSupplier || showSpecVersion || showConformanceProfile;
  // Any scan produces an SBOM, so upload is offered for every source.
  // A declaration opens questions before any scan; a credential stashed now
  // would sit on the server if they were cancelled, so it is not offered here.
  const showUpload = source !== "ai-declare";
  const busy = running || uploading || checking;

  /** A user edit owns the field from then on — even when cleared to empty,
   *  so the autofill never fights someone who deliberately blanked it. */
  const setProject = (v: string) => {
    setProjectDirty(true);
    clearError("project");
    setProjectRaw(v);
  };
  const setVersion = (v: string) => {
    setVersionDirty(true);
    clearError("version");
    setVersionRaw(v);
  };
  const setTarget = (v: string) => {
    clearError("target");
    setTargetRaw(v);
  };
  const setGitRef = (v: string) => {
    clearError("gitRef");
    setGitRefRaw(v);
  };
  const setExclude = (v: string) => {
    clearError("exclude");
    setExcludeRaw(v);
  };
  const setScanRoot = (v: string) => {
    userChoseRef.current = true;
    clearError("target");
    setScanRootRaw(v);
  };
  const setFile = (f: File | null) => {
    clearError("file");
    setFileRaw(f);
  };
  const setUploadUrl = (v: string) => {
    clearError("uploadUrl");
    setUploadUrlRaw(v);
  };
  const setUploadToken = (v: string) => {
    clearError("uploadToken");
    setUploadTokenRaw(v);
  };
  const setTruscaProjectId = (v: string) => {
    clearError("truscaProjectId");
    setTruscaProjectIdRaw(v);
  };

  // Prefill project/version from the scan source while the user hasn't touched
  // them. Clean fields *mirror* the suggestion (including clearing when it goes
  // away), so switching source or retyping the target never leaves a stale
  // guess behind. Version is only ever a real value from the source (docker
  // tag, versioned file name, SBOM metadata) — never a made-up "1.0".
  const launchIsOutput = capabilities.launchIsOutput === true;
  // A launch folder that is the results folder is not a project: no name is
  // taken from it and it is not the default.
  const hostDir = launchIsOutput ? undefined : capabilities.hostDir;

  // The folder to read project info from: the launch folder, or the added
  // folder with its sub-path. Only folders on this machine have one.
  const infoTarget = composeRootfsTarget(activeScanRoot, target);
  const infoSource: SourceType | null =
    source === "current-dir" && !launchIsOutput
      ? "current-dir"
      : source === "rootfs-dir" && infoTarget
        ? "rootfs-dir"
        : null;
  useEffect(() => {
    setProjectInfo(null);
    if (!infoSource) return;
    const ctl = new AbortController();
    const timer = window.setTimeout(() => {
      void getProjectInfo(infoSource, infoSource === "current-dir" ? "" : infoTarget, ctl.signal).then(
        (info) => {
          if (!ctl.signal.aborted) setProjectInfo(info);
        },
      );
    }, 250);
    return () => {
      window.clearTimeout(timer);
      ctl.abort();
    };
  }, [infoSource, infoTarget]);

  // When the folder the UI started in is the results folder, start on the
  // folder input with an added folder chosen, and come back to the folder just
  // added after the app restarts its scanner. Runs once the capabilities are
  // known, and never over something the user already picked.
  const rootsKey = scanRoots.map((r) => r.path).join("|");
  const appliedDefaultRef = useRef("");
  // The added folder chosen on load, which a return to the folder input starts on.
  const initialRootRef = useRef("");
  useEffect(() => {
    if (userChoseRef.current || !launchIsOutput) return;
    // Once per set of folders: the choice records what it has seen, so a
    // second run (React's development double-invoke) must not redo it.
    if (appliedDefaultRef.current === rootsKey) return;
    appliedDefaultRef.current = rootsKey;
    setSource("rootfs-dir");
    initialRootRef.current = chooseInitialRoot(scanRoots);
    setScanRootRaw(initialRootRef.current);
    // scanRoots is read through rootsKey.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [launchIsOutput, rootsKey]);

  useEffect(() => {
    if (projectDirty && versionDirty) return;
    let cancelled = false;
    const apply = (s: { project?: string; version?: string }) => {
      if (cancelled) return;
      if (!projectDirty) setProjectRaw(s.project ?? "");
      // Prefer a version the source states; otherwise seed the placeholder
      // default so the required field is satisfied on a first run — but only
      // once a target is actually identified (a suggested project). With no
      // target yet, both fields stay empty rather than showing a lone version.
      if (!versionDirty) setVersionRaw(pickVersion(s, projectInfo));
    };
    if (source === "sbom-upload" && file) {
      // The SBOM's own metadata beats filename guessing; fall back to the
      // filename when the file isn't parseable JSON (xml / tag-value SPDX)
      // or its metadata names nothing. A Yocto SPDX 2.2 archive is neither text
      // nor one document, so it goes straight to the filename rather than
      // reading a megabyte of compressed tar as a string.
      if (file.name.toLowerCase().endsWith(".spdx.tar.zst")) {
        apply(suggestIdentity(source, { fileName: file.name }));
      } else {
      void file
        .text()
        .then((text) => parseSbomIdentity(text))
        .catch(() => null)
        .then((id) => apply(id ?? suggestIdentity(source, { fileName: file.name })));
      }
    } else {
      // A selected scan root with no subpath: suggest from its host path (the
      // folder the user actually mounted), not the synthetic container path.
      const suggestFrom =
        activeScanRoot && !target.trim() ? activeScanRootHost : target;
      apply(suggestIdentity(source, { target: suggestFrom, fileName: file?.name, hostDir }));
    }
    return () => {
      cancelled = true;
    };
  }, [source, target, file, hostDir, projectDirty, versionDirty,
      activeScanRoot, activeScanRootHost, projectInfo]);

  /** Switching source resets the dependent inputs. */
  const changeSource = (s: SourceType) => {
    userChoseRef.current = true;
    setSource(s);
    setFileRaw(null);
    setTargetRaw("");
    // The launch folder when the list offers it, else the added folder chosen
    // on load (effectiveScanRoot takes the first one when none was).
    setScanRootRaw(launchIsOutput ? initialRootRef.current : "");
    setGitToken("");
    setGitRefRaw("");
    setUsage("");
    setUploadError(null);
    setErrors({});
  };

  const submit = async () => {
    setUploadError(null);
    const errs: FieldErrors = {};
    if (!project.trim()) errs.project = "validation.project";
    if (!version.trim()) errs.version = "validation.version";
    if (isText && !target.trim() && !activeScanRoot)
      errs.target = source === "rootfs-dir" && launchIsOutput ? "validation.targetFolder" : "validation.target";
    if (source === "git-url" && gitRef.trim() && !isValidGitRef(gitRef.trim()))
      errs.gitRef = "validation.gitRef";
    if (showExclude && exclude.split("\n").some((l) => l.trim() && !isValidExcludePath(l.trim().replace(/^(\.\/)+/, "").replace(/\/+$/, ""))))
      errs.exclude = "validation.exclude";
    if (uploadKind && !file) errs.file = "validation.file";
    if (showUpload && uploadEnabled) {
      if (!uploadUrl.trim()) errs.uploadUrl = "validation.uploadUrl";
      if (!uploadToken.trim()) errs.uploadToken = "validation.uploadToken";
      if (uploadTarget === "trusca" && !truscaProjectId.trim())
        errs.truscaProjectId = "validation.truscaProjectId";
    }
    setErrors(errs);
    const firstInvalid = FIELD_ORDER.find((k) => errs[k]);
    if (firstInvalid) {
      // Land keyboard/screen-reader users on the first field that needs fixing
      // (field keys double as the input ids). The Run button itself stays
      // enabled — disabling it would hide *why* the scan can't start.
      // After the errors are drawn: the line that names them sits above the
      // action bar and makes it taller, so the field is scrolled into view
      // against the bar's final height.
      setTimeout(() => document.getElementById(firstInvalid)?.focus(), 0);
      return;
    }

    // Questions that need an answer first. Not knowing the answer (the server
    // cannot be asked) never stops a scan.
    setChecking(true);
    // The folder's answer may still be on its way (it is asked for a moment after
    // the folder changes), so ask again rather than start without it.
    const info =
      projectInfo ??
      (infoSource
        ? await getProjectInfo(infoSource, infoSource === "current-dir" ? "" : infoTarget)
        : null);
    const merged = infoSource ? mergedProjects(info) : [];
    const overwrite = await scanExists(project.trim(), version.trim());
    setChecking(false);
    if (merged.length > 0 || overwrite) {
      setConfirm({ merged, overwrite });
      return;
    }
    await start(false);
  };

  /** The answer to the question above: start the scan (keeping a finished scan
   *  of the same name when asked to), or drop it. */
  const answerConfirm = (choice: "go" | "keep" | "cancel") => {
    setConfirm(null);
    if (choice !== "cancel") void start(choice === "keep");
  };

  /** Everything after the checks: upload the file, stash the credentials, run. */
  const start = async (timestamp: boolean) => {
    let token: string | undefined;
    let cred: string | undefined;
    let scanossCred: string | undefined;
    let uploadCred: string | undefined;
    if (uploadKind && file) {
      try {
        setUploading(true);
        setUploadPercent(0);
        token = (await uploadFile(file, uploadKind, setUploadPercent)).token;
      } catch (e) {
        setUploadError(describeUploadError(e));
        setUploading(false);
        setUploadPercent(null);
        return;
      }
      setUploading(false);
      setUploadPercent(null);
    }
    // Private git URL: stash the token (single-use) so it never hits the query string.
    if (source === "git-url" && gitToken.trim()) {
      try {
        setUploading(true);
        cred = (await stashGitCred(gitToken.trim())).credId;
      } catch (e) {
        setUploadError(describeUploadError(e));
        setUploading(false);
        return;
      }
      setUploading(false);
    }

    // SCANOSS token: stashed the same single-use way so the OSSKB key never hits
    // the scan-stream query string. Only relevant when vendored ID is active.
    if (showVendored && identifyVendored && scanossToken.trim()) {
      try {
        setUploading(true);
        scanossCred = (await stashGitCred(scanossToken.trim())).credId;
      } catch (e) {
        setUploadError(describeUploadError(e));
        setUploading(false);
        return;
      }
      setUploading(false);
    }

    // Upload token: stashed the same single-use way so the API key never hits the
    // scan-stream query string.
    if (showUpload && uploadEnabled && uploadToken.trim()) {
      try {
        setUploading(true);
        uploadCred = (await stashGitCred(uploadToken.trim())).credId;
      } catch (e) {
        setUploadError(describeUploadError(e));
        setUploading(false);
        return;
      }
      setUploading(false);
    }

    const effectiveTarget = composeRootfsTarget(activeScanRoot, target);
    if (activeScanRoot) rememberScanRoot(scanRoots, activeScanRoot);

    onRun({
      project: project.trim(),
      version: version.trim(),
      source: effectiveSource,
      target: isText ? effectiveTarget : undefined,
      token,
      cred,
      gitRef: source === "git-url" ? gitRef.trim() : undefined,
      exclude: showExclude
        ? exclude.split("\n").map((line) => line.trim()).filter(Boolean)
        : undefined,
      scanossCred,
      // Which language the pipeline's own generated prose (notice, conformance,
      // security, AI-profile reports, model/dataset risk reasons) renders in.
      // The scan reads whatever language this shell is showing right now, not
      // a server-side setting; server.py falls back to "en" for anything else.
      lang: i18n.resolvedLanguage ?? i18n.language,
      // ANALYZE forces notice+security on (needed for the risk report), and so
      // does turning deep CVE on (see securityForced above). AI-model scans
      // have no package CVEs, so security is off there regardless.
      notice: isAnalyze ? true : notice,
      security: isAiModel ? false : securityForced ? true : security,
      deepLicense: showDeepLicense ? deepLicense : false,
      identifyVendored: showVendored ? identifyVendored : false,
      matchPartial: showVendored && identifyVendored && matchPartial,
      resolveModels: showResolveModels ? resolveModels : false,
      byteStable: showByteStable ? byteStable : false,
      asSource: asSourceToSend(showDeepSource, deepSource, asSource),
      analyzeCpeIndex: showAnalyzeCpeIndex ? analyzeCpeIndex : false,
      detection: showDetection && !readLockFile ? "build" : "auto",
      buildTool: buildToolToSend(showBuildTool, buildTool),
      noComponents: showReadDeclared && !readDeclared,
      conformanceProfile: showConformanceProfile ? conformanceProfile : undefined,
      // Outbound license: only where we generate the SBOM (see showOutboundLicense).
      license: showOutboundLicense ? outboundLicense.trim() : "",
      // SBOM author: hidden (and so never sent) for ANALYZE (see showSbomAuthor).
      sbomAuthor: showSbomAuthor ? sbomAuthor.trim() : "",
      // Product supplier: hidden like the SBOM author (see showSupplier).
      supplier: showSupplier ? supplier.trim() : "",
      // CycloneDX version: not sent for ANALYZE (see showSpecVersion).
      specVersion: showSpecVersion ? specVersion : undefined,
      // AI-model only: grade the assessment against the chosen usage.
      usage: isAiModel && usage ? usage : undefined,
      // Deep CVE matching: opt-in wherever offered (see showDeepCve); ignored
      // (sent false) when hidden.
      deepCve: showDeepCve ? deepCve : false,
      reachability: reachabilityOn,
      timestamp: timestamp || undefined,
      uploadTarget: showUpload && uploadEnabled ? uploadTarget : "",
      uploadUrl: showUpload && uploadEnabled ? uploadUrl.trim() : "",
      uploadCred,
      truscaProjectId:
        showUpload && uploadEnabled && uploadTarget === "trusca"
          ? truscaProjectId.trim()
          : "",
    });
  };

  // "Outputs" = what gets generated. Scan-method options (deep license / vendored
  // identification) are surfaced separately, not as outputs. SPDX is NOT here: it
  // is a format conversion of the BOM the scan always writes, so the results
  // screen exports it on demand instead of making the user decide up front.
  const options: OptionToggle[] = [
    { key: "notice", value: isAnalyze ? true : notice, set: setNotice, forced: isAnalyze },
    // AI-model scans skip the (empty) security report. Forced on for ANALYZE
    // and whenever deep CVE matching is on (see securityForced above).
    ...(isAiModel
      ? []
      : [{ key: "security", value: securityForced ? true : security, set: setSecurity, forced: securityForced }]),
  ];

  return {
    project, setProject,
    version, setVersion,
    source, changeSource,
    target, setTarget,
    scanRoot: shownScanRoot, setScanRoot, scanRoots,
    deepSource, setDeepSource, showDeepSource,
    asSource, setAsSource,
    gitToken, setGitToken,
    gitRef, setGitRef,
    exclude, setExclude, showExclude,
    usage, setUsage,
    file, setFile,
    deepLicense, setDeepLicense,
    identifyVendored, setIdentifyVendored,
    matchPartial, setMatchPartial,
    resolveModels, setResolveModels, showResolveModels,
    deepCve, setDeepCve,
    reachability, setReachability,
    byteStable, setByteStable,
    analyzeCpeIndex, setAnalyzeCpeIndex,
    readLockFile, setReadLockFile, showDetection,
    buildTool, setBuildTool, showBuildTool, advisory,
    readDeclared, setReadDeclared, showReadDeclared, readDeclaredChanged,
    conformanceProfile, setConformanceProfile,
    outboundLicense, setOutboundLicense,
    sbomAuthor, setSbomAuthor,
    supplier, setSupplier,
    specVersion, setSpecVersion,
    scanossToken, setScanossToken,
    uploadEnabled, setUploadEnabled,
    uploadTarget, setUploadTarget,
    uploadUrl, setUploadUrl,
    uploadToken, setUploadToken,
    truscaProjectId, setTruscaProjectId,
    errors, uploadError, uploading, checking, uploadPercent,
    busy, uploadKind, textInput, isText, isAnalyze, isAiModel, showVendored,
    showDeepLicense, showDeepCve, showReachability, showByteStable, showAnalyzeCpeIndex, showOutboundLicense,
    showSbomAuthor,
    showSupplier,
    showSpecVersion,
    showConformanceProfile,
    showScanOptions, showFormatOptions, showUpload,
    options, submit, confirm, answerConfirm, launchIsOutput,
    capabilities,
  };
}

export type ScanFormState = ReturnType<typeof useScanForm>;
