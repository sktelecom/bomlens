// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import { DownloadIcon } from "@primer/octicons-react";
import { Button, Spinner } from "@primer/react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import { AppShell } from "./AppShell";
import type { NavPlace } from "./Sidebar";
import { DeclareFlow } from "./DeclareFlow";
import { ExternalLookup } from "./ExternalLookup";
import { GlobalSearch } from "./GlobalSearch";
import { NewScan } from "./NewScan";
import { ProgressLog } from "./ProgressLog";
import { RecentScans } from "./RecentScans";
import { unloadGuardEnabled, warnBeforeUnload } from "@/lib/unloadGuard";
import { OverviewHeaderLines } from "./Overview";
import { ResultHeader } from "./ResultHeader";
import { ResultSection } from "./ResultSections";
import { CONFORMANCE_ACTIONS_SLOT } from "./ConformancePanel";
import { VULN_ACTIONS_SLOT } from "./VulnerabilitiesTable";
import { MATCH_ACTIONS_SLOT } from "./matches/MatchReviewScreen";
import { ReportProblemDialog } from "./ReportProblemDialog";
import { AndroidSdkDialog } from "./AndroidSdkDialog";
import { ScanRunning } from "./ScanRunning";
import { ConfirmDialog } from "./ui/dialog";
import {
  ANDROID_SDK_IMAGE_MISSING,
  attachScan,
  cancelScan,
  errorCodeOf,
  deleteScan,
  downloadAllUrl,
  fileUrl,
  getCapabilities,
  listScans,
  loadScan,
  withAllComponents,
  startScan,
  type Capabilities,
  type DoneEvent,
  type MatchState,
  type RecentScan,
  type ScanConfig,
  type ScanHandlers,
  type ScanParams,
  type ScanWaiting,
  type Severity,
} from "@/lib/api";
import { failureKeyForCode } from "@/lib/failureExplain";
import { androidSdkNeed, canReplayScan, type AndroidSdkNeed } from "@/lib/androidSdk";
import { conformanceReports } from "@/lib/conformance";
import { IS_STATIC_DEMO } from "@/lib/demo";
import { type LicenseRiskTier } from "@/lib/licenses";
import { hasIncompleteSteps } from "@/lib/pipelineSteps";
import {
  type RecentScanLink,
  type SectionId,
  visibleSectionIds,
} from "@/lib/nav";
import {
  buildHash,
  homeHash,
  lookupHash,
  newHash,
  parseHash,
  runningHash,
  scanHash,
  type RouteQuery,
} from "@/lib/route";
import { attachedLogStart, noteScanStopping, scanEndOf } from "@/lib/runningScans";
import { formatNumber } from "@/lib/format";
import { deriveScanContext, sectionCounts } from "@/lib/results";
import { type ProjectName, projectText, scanProjectName } from "@/lib/scanTitle";
import { useToast } from "@/lib/toast";

type Status = "idle" | "running" | "done" | "error";

/** How long opening a scan waits for the scan list before drawing. */
const LIST_WAIT_MS = 3000;

/** Scan-kind label key for the result-header subtitle, keyed by the CycloneDX
 *  root component type (available on re-open, unlike the scan MODE). AI wins,
 *  handled separately; unknown/absent types fall back to a generic SBOM. */
const SCAN_KIND_KEY: Record<string, string> = {
  application: "result.kindSource",
  library: "result.kindSource",
  framework: "result.kindSource",
  firmware: "result.kindFirmware",
  container: "result.kindImage",
  "operating-system": "result.kindRootfs",
  data: "result.kindAnalyze",
};

/**
 * Label key for the subtitle under the result heading — what was scanned.
 *
 * The saved input comes first: a submitted supplier SBOM usually declares
 * "application" at its root, indistinguishable from a source scan, so reading
 * the component type alone called it Source. Everything else keeps using the
 * component type, which survives a re-open where the scan MODE does not.
 */
/** Sections that are one wide table or tree: they use the whole content width.
 *  Every other section keeps a reading width, left-aligned under the same
 *  header, so the title does not move when the section changes. */
const WIDE_SECTIONS: ReadonlySet<SectionId> = new Set([
  "components",
  "dependencies",
  "sourceTree",
  "vulnerabilities",
  "artifacts",
  "matches",
]);

/** Sections that keep a reading width below 2xl and take the whole content
 *  width from there: the ones with a narrow column beside the main one, and
 *  Models & datasets, whose dataset table and G7 checklist would otherwise
 *  stop two thirds across a wide screen while every other section fills it. */
const TWO_COLUMN_SECTIONS: ReadonlySet<SectionId> = new Set([
  "overview",
  "licenses",
  "conformance",
  "models",
]);

function scanKindKey(isAi: boolean, result: DoneEvent): string {
  if (isAi) return "result.kindAi";
  if (result.scanConfig?.source === "sbom-upload") return "result.kindAnalyze";
  return SCAN_KIND_KEY[result.sbom?.componentType ?? ""] ?? "result.kindSbom";
}

/** Map a stored scan to the top bar's Recent-menu link shape. */
function toRecentLink(s: RecentScan): RecentScanLink {
  const sev = s.maxSeverity;
  return {
    id: s.id,
    label: projectText({ name: s.project, version: s.version || undefined }),
    name: s.project,
    version: s.version || undefined,
    topSeverity:
      sev === "CRITICAL" || sev === "HIGH" || sev === "MEDIUM" || sev === "LOW"
        ? sev
        : "NONE",
  };
}

/**
 * The new shell application (behind `?ui=next`). Same scan state machine as the
 * classic app — the form, the SSE live log and the result content are reused
 * verbatim — re-laid-out into the AppShell: results move from tabs to the
 * left-rail sections.
 *
 * The URL hash is the single source of truth for what's shown:
 *   `#/`                    → the New scan screen (idle),
 *   `#/scan/<id>`           → that scan's Overview,
 *   `#/scan/<id>/<section>` → that scan's section.
 * Every navigation element is a real `<a href="#/…">`, so the browser handles
 * open-in-new-tab; a `hashchange` listener drives the in-app transition.
 */
export function NextApp() {
  const { t, i18n } = useTranslation();
  const { toast } = useToast();
  const [status, setStatus] = useState<Status>("idle");
  const [logs, setLogs] = useState<string[]>([]);
  // The running scan waits for another scan of the same folder (the server's
  // `waiting` event, replayed to a tab that joins while it waits).
  const [waiting, setWaiting] = useState<ScanWaiting | null>(null);
  // The failure message surfaced on the Scan-running screen when a scan can't
  // run (stream/launch error), so it isn't buried in the log.
  const [scanError, setScanError] = useState<string | null>(null);
  // Set alongside scanError when the server could classify the failure (e.g.
  // a git clone that failed because the repo is missing or private): an i18n
  // key for a friendlier headline, with scanError kept as the raw detail.
  const [scanErrorKey, setScanErrorKey] = useState<string | null>(null);
  // The scan did not start because the Android SDK image is missing: the dialog
  // offers to build it instead of showing a failure.
  const [androidNeed, setAndroidNeed] = useState<AndroidSdkNeed | null>(null);
  // Mirrors androidNeed for the stream handlers: the browser also reports the
  // server's own `error` event through the stream's generic error callback, which
  // reaches onError with no message right after the structured one.
  const androidNeedRef = useRef(false);
  const [result, setResult] = useState<DoneEvent | null>(null);
  // The project a live scan was started for: it has no id (and so no entry in
  // the scan list) until it finishes.
  const [liveProject, setLiveProject] = useState<ProjectName>();
  // Whether the live scan asked for deep CVE matching, so its step is shown.
  // From the form for a scan started here, from the server for one joined.
  const [runDeepCve, setRunDeepCve] = useState(false);
  // The id of a past scan being fetched, so a deep link shows a loading state
  // rather than the home screen until the scan arrives.
  const [opening, setOpening] = useState<string | null>(null);
  const [activeSection, setActiveSection] = useState<SectionId>("overview");
  // Mirrored into a ref so the URL writer can read the current section without
  // taking it as a dependency and being rebuilt on every section change.
  const activeSectionRef = useRef(activeSection);
  activeSectionRef.current = activeSection;
  // Which idle screen is shown: Recent scans (home/logo), New scan (#/new) or
  // External lookup (#/lookup).
  const [homeView, setHomeView] = useState<"recent" | "new" | "lookup">("recent");
  const homeViewRef = useRef(homeView);
  homeViewRef.current = homeView;
  const [capabilities, setCapabilities] = useState<Capabilities>({
    firmware: false,
    docker: true,
  });
  // Mirrored so `route()` can read the latest capabilities without taking
  // them as a dependency, for the same reason `activeSectionRef` exists below.
  const capabilitiesRef = useRef(capabilities);
  capabilitiesRef.current = capabilities;
  const [recent, setRecent] = useState<RecentScan[]>([]);
  // The first list request has answered. Until then an empty list is not "no
  // scans yet", and the first-run screen must not flash before earlier scans
  // appear.
  const [recentLoaded, setRecentLoaded] = useState(false);
  // The scan a delete button asked to remove, waiting on the confirm dialog.
  const [pendingDelete, setPendingDelete] = useState<string | null>(null);
  // A finished scan's config, parked here when the user hits "Re-scan" so the
  // New scan form can seed itself from it. The form reads it once on mount and
  // clears it, so a subsequent plain New scan starts blank.
  const [pendingRescan, setPendingRescan] = useState<ScanConfig | null>(null);
  // Field the New scan form should focus when it opens from a re-scan prompt.
  const [pendingFocus, setPendingFocus] = useState<"license" | null>(null);
  // A model described from its declaration: the form's settings wait here while
  // the questions are answered. `saved` is the declaration of a scan being
  // re-run, read when Re-scan was pressed.
  const [declaring, setDeclaring] = useState<{ params: ScanParams; saved?: Promise<unknown> } | null>(null);
  // The declaration read for a Re-scan, as the request itself: the questions
  // wait for it however late it lands, and it is used once. A newer Re-scan
  // replaces it; leaving for another screen drops it.
  const savedDeclarationRef = useRef<Promise<unknown> | undefined>(undefined);
  // The active section's filter and sort state, read from the URL hash. Keeping
  // it here rather than inside each table is what makes a filtered view
  // linkable and lets it survive a reload: the hash is the one source, and a
  // pick routed in from another section is just a hash with a query on it.
  const [sectionQuery, setSectionQuery] = useState<RouteQuery>({});
  // The item of a section that has them (a source match under review).
  const [sectionItem, setSectionItem] = useState<string | undefined>(undefined);

  // The scan id currently held in `result` — so the hash router can tell a
  // section change (no reload) from opening a different scan (reload).
  const loadedIdRef = useRef<string | null>(null);
  // Stops the request of the scan being opened.
  const openAbortRef = useRef<AbortController | null>(null);
  // The id of an in-flight live scan (from the stream's `started` event), so
  // Cancel can name it and its `done` can set the URL.
  const runningIdRef = useRef<string | null>(null);
  // The params of the last started scan, so a failed run can be retried — but
  // only when they carry no single-use upload token or stashed credential.
  const lastParamsRef = useRef<ScanParams | null>(null);

  // On a section change focus moves to the section heading, so keyboard and
  // screen-reader users land on (and hear) the new section instead of being
  // left on the navigation link. Skipped on the first run so the initial load
  // does not grab focus.
  const didMountRef = useRef(false);

  // The live scan's SSE stream. Held so leaving the running view (new scan,
  // opening a past scan) can close it — otherwise a backgrounded scan finishes
  // later and hijacks whatever the user is now looking at.
  const streamRef = useRef<EventSource | null>(null);
  const closeStream = () => {
    streamRef.current?.close();
    streamRef.current = null;
  };

  // The scan list request in flight (or done). Opening a scan waits for it, so
  // the scan is named from the list ("project version") on its first render
  // rather than by its run id.
  const recentLoadRef = useRef<Promise<void> | null>(null);
  // The latest list, for showScan to tell whether it already names a scan.
  const recentRef = useRef<RecentScan[]>([]);
  // True while a list request is on its way, so a second caller joins it.
  const recentPendingRef = useRef(false);
  const refreshRecent = () => {
    recentPendingRef.current = true;
    const load = listScans()
      .then((list) => {
        recentRef.current = list;
        setRecent(list);
        setRecentLoaded(true);
      })
      .finally(() => {
        if (recentLoadRef.current === load) recentPendingRef.current = false;
      });
    recentLoadRef.current = load;
    return load;
  };

  useEffect(() => {
    getCapabilities().then((caps) => {
      setCapabilities(caps);
      // setCapabilities only schedules the re-render that would refresh
      // capabilitiesRef; writing it directly here means route(), called on
      // the very next line, already sees the real value instead of the
      // still-stale default from before this render.
      capabilitiesRef.current = caps;
      // A deep-linked `#/lookup` parsed before capabilities arrived cannot
      // yet know whether externalLookup is on, so re-run the router now that
      // it does: a genuinely-off build still bounces home (see route()'s
      // "false, not undefined" check below).
      routeRef.current();
    });
    void refreshRecent();
  }, []);

  // Closing the tab or window ends a running scan and keeps nothing of it,
  // unless a tab joins it again within the server's grace (a reload does), so
  // the browser asks first. Only while a scan runs.
  useEffect(() => {
    if (status !== "running" || !unloadGuardEnabled()) return;
    window.addEventListener("beforeunload", warnBeforeUnload);
    return () => window.removeEventListener("beforeunload", warnBeforeUnload);
  }, [status]);

  // Reset to the idle New scan screen (in-memory state only; the URL is set by
  // the caller — clicking a `#/` anchor — or by the hash router).
  const resetToHome = useCallback(() => {
    closeStream();
    runningIdRef.current = null;
    loadedIdRef.current = null;
    setStatus("idle");
    setLogs([]);
    setWaiting(null);
    setResult(null);
    setLiveProject(undefined);
    setOpening(null);
    setActiveSection("overview");
  }, []);

  // Show a past/finished scan for the given id + section. Loads it if it isn't
  // already the current result; falls back home if its artifacts are gone.
  const showScan = useCallback(
    (id: string, section: SectionId) => {
      // Same scan already loaded → just switch the section (no reload, no flash).
      if (loadedIdRef.current === id) {
        // Back to the open scan while another was loading: that load is moot.
        openAbortRef.current?.abort();
        setOpening(null);
        setActiveSection(section);
        return;
      }
      closeStream();
      runningIdRef.current = null;
      setOpening(id);
      // Wait for the scan list so the first render names the scan from it, but
      // not for long: past LIST_WAIT_MS the scan draws with the name from its
      // settings, and the list renames it when it lands.
      // A list that does not have this scan yet (one finished since) is asked
      // again; one that has it is reused.
      // One on its way is joined rather than repeated.
      const known = recentRef.current.some((s) => s.id === id) || recentPendingRef.current;
      const listed = ((known && recentLoadRef.current) || refreshRecent()).catch(() => undefined);
      let timer = 0;
      const listedOrLate = Promise.race([
        listed,
        new Promise<void>((r) => {
          timer = window.setTimeout(r, LIST_WAIT_MS);
        }),
      ]).finally(() => window.clearTimeout(timer));
      // A scan opened while another is still on its way replaces it.
      openAbortRef.current?.abort();
      const abort = new AbortController();
      openAbortRef.current = abort;
      void Promise.all([loadScan(id, abort.signal), listedOrLate]).then(([done]) => {
        if (abort.signal.aborted) return;
        setOpening((o) => (o === id ? null : o));
        // Navigated away meanwhile, to another screen or to another scan: a
        // late answer for this one must not cover what is now on screen.
        const now = parseHash(window.location.hash);
        if (now.kind !== "scan" || now.id !== id) return;
        if (!done) {
          // Artifacts missing (e.g. a live-only scan that was never stored, or a
          // deleted one). Falling back to the scan list is right, but doing it
          // silently left whoever followed a stale link staring at a list with
          // no idea why: say which scan could not be opened.
          toast(t("recent.scanNotFound", { id }));
          window.location.hash = homeHash();
          return;
        }
        loadedIdRef.current = id;
        setLogs([]);
        setLiveProject(undefined);
        setResult(done);
        setStatus(done.ok ? "done" : "error");
        setActiveSection(section);
      });
    },
    // refreshRecent only reads refs and the state setter.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [t, toast],
  );

  // Switch to one of the idle home views (Recent or New scan), resetting any
  // loaded/running scan state first. Shared by the hash router (on a `#/` or
  // `#/new` navigation) and by the "New scan" controls below, which must reset
  // the same way even when the hash is already `#/new` and so fires no
  // `hashchange` (see goToNewScan).
  const enterHome = useCallback(
    (kind: "recent" | "new") => {
      // Scan management shows the current list whenever it is entered from
      // another screen. Already on it (the first render, or the router running
      // again once capabilities arrive), the list on hand is current: the mount
      // effect has requested it, and a second request would only repeat it.
      const alreadyThere =
        homeViewRef.current === "recent" && loadedIdRef.current === null && status === "idle";
      if (kind === "recent" && !alreadyThere) void refreshRecent();
      setHomeView(kind);
      setOpening(null);
      // Open questions belong to the form they were started from; any other
      // way into the home screens starts over.
      setDeclaring(null);
      if (kind === "recent") savedDeclarationRef.current = undefined;
      if (loadedIdRef.current !== null || status !== "idle") resetToHome();
    },
    [status, resetToHome],
  );

  // The hash router: parse on mount and on every hashchange. Skip while a live
  // scan is running — that view is owned by the run() state machine, not the URL
  // (there is no id yet), and run()'s done handler sets the URL when it finishes.
  const route = useCallback(() => {
    if (status === "running") return;
    const parsed = parseHash(window.location.hash);
    if (parsed.kind === "recent" || parsed.kind === "new") {
      enterHome(parsed.kind);
      return;
    }
    if (parsed.kind === "lookup") {
      // Only bounce on a definite "off": capabilities start undefined until
      // getCapabilities() resolves, and treating "not yet loaded" the same as
      // "disabled" would drop a deep link raced against that first fetch.
      if (capabilitiesRef.current.externalLookup === false || IS_STATIC_DEMO) {
        window.location.hash = homeHash();
        return;
      }
      setHomeView("lookup");
      setOpening(null);
      setSectionQuery(parsed.query ?? {});
      if (loadedIdRef.current !== null || status !== "idle") resetToHome();
      return;
    }
    if (parsed.kind === "running") {
      attachRef.current(parsed.id);
      return;
    }
    setSectionQuery(parsed.query ?? {});
    setSectionItem(parsed.item);
    showScan(parsed.id, parsed.section);
  }, [status, enterHome, showScan]);

  // Explicit "New scan" affordances (TopBar, Sidebar, the failed-scan error
  // card) call this directly instead of relying solely on the `<a href="#/new">`
  // they still carry. A scan started from `#/new` that then fails (no `done`
  // event, so the URL never moved off `#/new`) leaves the hash unchanged when
  // one of these is clicked, so the browser fires no `hashchange` and the
  // router above never re-runs. Resetting state here first makes the click work
  // either way; setting the hash afterwards is a no-op when it's already
  // `#/new` and a normal navigation otherwise (harmless if it re-triggers the
  // router — state is already reset, so that second pass does nothing further).
  const goToNewScan = useCallback(() => {
    savedDeclarationRef.current = undefined;
    enterHome("new");
    if (window.location.hash !== newHash()) window.location.hash = newHash();
  }, [enterHome]);

  // External lookup's top-bar icon (see TopBar.onLookup): the hash router
  // bails out entirely while a scan is running (`route()`'s first line), the
  // same way it does for `#/new` and `#/scan/*` — that guard exists because a
  // live run has no id yet and owns the running-scan view itself. So reaching
  // Lookup mid-run needs the same imperative reset-then-navigate shape
  // goToNewScan uses instead of relying on the plain `<a href>` alone.
  const goToLookup = useCallback(() => {
    setHomeView("lookup");
    if (loadedIdRef.current !== null || status !== "idle") resetToHome();
    if (window.location.hash !== lookupHash()) window.location.hash = lookupHash();
  }, [status, resetToHome]);

  // Run the router on mount and on real navigations (hashchange) only — never on
  // a bare status change. Re-running it on status change would, when a scan
  // started from #/new fails (status → error while the hash is still #/new),
  // call resetToHome() and dump the user back to an empty form, hiding the
  // failure. The ref keeps the listener pointed at the latest route().
  const routeRef = useRef(route);
  routeRef.current = route;
  useEffect(() => {
    const onHash = () => routeRef.current();
    onHash();
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  // Move focus to the section heading when the active section changes, so a
  // keyboard/screen-reader user follows the content instead of staying on the
  // rail link. Skipped on first mount to avoid stealing initial focus.
  useEffect(() => {
    if (!didMountRef.current) {
      didMountRef.current = true;
      return;
    }
    // Only a result section's own title: leaving a scan for the New scan form
    // (Re-scan) also resets the section, and that form focuses its own field.
    const heading = document.querySelector<HTMLElement>(".bl-result-title");
    if (!heading) return;
    // A new section starts at its top, whatever the last one was scrolled to;
    // the title's scroll-margin keeps it clear of the sticky top bar.
    window.scrollTo(0, 0);
    heading.tabIndex = -1;
    heading.focus();
  }, [activeSection]);

  // Close the live scan stream if the app unmounts.
  useEffect(() => () => streamRef.current?.close(), []);

  // Deleting a scan removes its output files from disk, and the server keeps no
  // copy — there is nothing to undo afterwards. So the guard goes in front: both
  // delete controls (the Recent table and the top-bar menu) park the id here and
  // the dialog is what actually calls the API.
  const pendingScan = recent.find((s) => s.id === pendingDelete);
  // Name the scan in the prompt so the user sees which one is going. Falls back
  // to the id when the list hasn't caught up with the menu.
  const pendingLabel = pendingScan
    ? [pendingScan.project, pendingScan.version].filter(Boolean).join(" ")
    : (pendingDelete ?? "");
  // Bold the scan name without react-i18next's Trans, which would bundle an
  // extra HTML parser. The marker splits the translated sentence around the name.
  const nameMark = "\u0000";
  const deleteBody = t("recent.confirmDeleteBody", { scan: nameMark })
    .replace(/<\/?b>/g, "")
    .split(nameMark)
    .flatMap((part, i) =>
      i === 0 ? [part] : [<strong key={i} className="font-semibold text-foreground">{pendingLabel}</strong>, part],
    );

  const confirmDelete = () => {
    const id = pendingDelete;
    setPendingDelete(null);
    if (!id) return;
    void deleteScan(id).then(async (ok) => {
      const stayedOnList = homeViewRef.current === "recent" && loadedIdRef.current === null;
      await refreshRecent().catch(() => undefined);
      if (ok && stayedOnList) {
        // The row that held focus is gone; put it on the list's heading rather
        // than letting it fall to the start of the document.
        const heading = document.querySelector<HTMLElement>("main h1");
        if (heading) {
          heading.tabIndex = -1;
          heading.focus();
        }
      }
      if (!ok) {
        toast(t("recent.deleteFailed"));
        return;
      }
      toast(t("recent.deleted"));
      // If we're viewing the scan we just deleted, drop back to Scan management.
      if (loadedIdRef.current === id) window.location.hash = homeHash();
    });
  };

  const scan = useMemo(() => deriveScanContext(result), [result]);
  const recentLinks = useMemo(() => recent.map(toRecentLink), [recent]);
  const counts = useMemo(
    () => (result ? sectionCounts(result, (n) => formatNumber(n, i18n.language)) : undefined),
    [result, i18n.language],
  );

  // Keep the active section valid for the current result (e.g. a new scan
  // without a dependency graph must not stay on the Dependencies section).
  useEffect(() => {
    if (!result) return;
    const available = visibleSectionIds(scan);
    if (!available.includes(activeSection)) setActiveSection("overview");
  }, [result, scan, activeSection]);

  const run = (params: ScanParams) => {
    // The declaration input has nothing to scan until its questions are
    // answered: open them, and start the scan from there with the uploaded
    // declaration's token.
    if (params.source === "ai-declare" && !params.token) {
      setDeclaring({ params, saved: savedDeclarationRef.current });
      savedDeclarationRef.current = undefined;
      return;
    }
    savedDeclarationRef.current = undefined;
    closeStream(); // drop any previous stream before starting a new one
    loadedIdRef.current = null;
    runningIdRef.current = null;
    lastParamsRef.current = params;
    setOpening(null);
    setStatus("running");
    setLogs([]);
    setWaiting(null);
    setScanError(null);
    setScanErrorKey(null);
    setAndroidNeed(null);
    androidNeedRef.current = false;
    setResult(null);
    setActiveSection("overview");
    setLiveProject({
      name: params.project,
      version: params.version || undefined,
    });
    setRunDeepCve(Boolean(params.deepCve));
    streamRef.current = startScan(params, scanHandlers());
  };

  // What the live stream's events do, the same for a scan started here and one
  // joined from the address (`#/running/<id>`) or the running-scans notice.
  const scanHandlers = (): ScanHandlers => ({
    onStarted: (info) => {
      runningIdRef.current = info.id;
      if (info.attached) {
        setLiveProject({ name: info.project, version: info.version || undefined });
        setRunDeepCve(info.deepCve);
        const lead = attachedLogStart(info, (count) => t("run.attachTrimmed", { count }));
        if (lead.length) setLogs(lead);
      }
      // The address names the running scan, so a reload joins it again.
      const target = runningHash(info.id);
      if (window.location.hash !== target) window.history.replaceState(null, "", target);
    },
    onLog: (line) => setLogs((prev) => [...prev, line]),
    onWaiting: setWaiting,
    onDone: (done) => {
      streamRef.current = null;
      setWaiting(null);
      // Cancelled from another tab: nothing was kept, so there is no result
      // to land on. This tab's own Cancel closes the stream before this.
      if (scanEndOf(done) === "cancelled") {
        // Listed as running until the server has finished stopping it.
        noteScanStopping(done.id || runningIdRef.current || "");
        toast(t("run.cancelledElsewhere"));
        resetToHome();
        setHomeView("new");
        window.history.replaceState(null, "", newHash());
        return;
      }
      // The scan was not started; the dialog already has the answer.
      const doneCode = errorCodeOf(done);
      if (doneCode === ANDROID_SDK_IMAGE_MISSING) return;
      const hiddenKey = failureKeyForCode(doneCode);
      if (hiddenKey) setScanErrorKey((k) => k ?? hiddenKey);
      setResult(done);
      setStatus(done.ok ? "done" : "error");
      void refreshRecent(); // the finished scan is now in history
      // Point the URL at the finished scan so it has a shareable/reopenable
      // address. Prefer the server-provided id (exact artifact prefix).
      const id = done.id;
      if (id) {
        loadedIdRef.current = id;
        runningIdRef.current = null;
        window.history.replaceState(null, "", scanHash(id));
      }
    },
    onError: (message, key, extra) => {
      const need = androidSdkNeed(extra);
      if (!message && androidNeedRef.current) return;
      if (need) {
        androidNeedRef.current = true;
        setLogs((prev) => [...prev, `✖ ${message ?? ""}`]);
        setAndroidNeed(need);
        return;
      }
      if (message) {
        setLogs((prev) => [...prev, `✖ ${message}`]);
        setScanError(message);
        setScanErrorKey(key ?? failureKeyForCode(errorCodeOf(extra)) ?? null);
      }
      setStatus((s) => (s === "running" ? "error" : s));
    },
  });

  // Follow a scan already running on the server: one this tab started before
  // a reload, or one another tab started. The log so far arrives first. A
  // scan that is no longer running opens as a past scan instead (its result,
  // or the not-found notice when it was cancelled).
  const attachTo = (id: string) => {
    if (runningIdRef.current === id && streamRef.current) return;
    closeStream();
    loadedIdRef.current = null;
    runningIdRef.current = id;
    // Nothing here to retry with: the settings belong to the tab that started it.
    lastParamsRef.current = null;
    setOpening(null);
    setStatus("running");
    setLogs([]);
    setWaiting(null);
    setScanError(null);
    setScanErrorKey(null);
    setAndroidNeed(null);
    androidNeedRef.current = false;
    setResult(null);
    setActiveSection("overview");
    setLiveProject(undefined);
    setRunDeepCve(false);
    streamRef.current = attachScan(id, {
      ...scanHandlers(),
      onMissing: () => {
        streamRef.current = null;
        runningIdRef.current = null;
        setStatus("idle");
        window.history.replaceState(null, "", scanHash(id));
        showScan(id, "overview");
      },
    });
  };
  // The router is memoised; it reaches the latest attachTo through this.
  const attachRef = useRef(attachTo);
  attachRef.current = attachTo;

  // "Re-scan": park the finished scan's config and open the New scan form so the
  // user can adjust toggles and run it again (not an immediate re-run). The form
  // consumes the parked config once and clears it.
  const handleRescan = (config: ScanConfig, focus?: "license") => {
    setPendingRescan(config);
    setPendingFocus(focus ?? null);
    savedDeclarationRef.current = undefined;
    // A declared model re-runs from its own declaration: read it now, while the
    // scan it belongs to is the one on screen.
    const decl = result?.results.find((f) => f.name.endsWith("_ai-declaration.json"));
    if (config.source === "ai-declare" && decl && loadedIdRef.current) {
      savedDeclarationRef.current = fetch(fileUrl(loadedIdRef.current, decl.name))
        .then((r) => (r.ok ? (r.json() as Promise<unknown>) : undefined))
        .catch(() => undefined);
    }
    window.location.hash = newHash();
  };

  // A global-search pick navigates to the section with the term in the URL, so
  // the view it lands on can be shared or reloaded like any other.
  const handleSearchPick = (section: SectionId, term: string) => {
    if (loadedIdRef.current) {
      window.location.hash = scanHash(loadedIdRef.current, section, { q: term });
    }
  };

  // A GlobalSearch "look it up externally" pick routes to the Lookup screen
  // with the term in the URL; the screen itself makes the request, not this
  // handler, so typing never fires one.
  const handleLookupPick = (term: string) => {
    window.location.hash = lookupHash(term);
  };

  // The Lookup screen ran a query, so reflect it in the URL (replaced, not
  // pushed, same reasoning as handleQueryChange below) so the result is a
  // shareable link without the screen touching the hash itself.
  const handleLookupQueryChange = useCallback((query: RouteQuery) => {
    const next = buildHash({ kind: "lookup", query });
    if (next === window.location.hash) return;
    window.history.replaceState(null, "", next);
  }, []);

  // An Overview risk-bar click, or a name picked out of a result table, routes
  // into the section with that filter applied.
  const handleFilterPick = (
    section: SectionId,
    filter: {
      severity?: Severity;
      tier?: LicenseRiskTier;
      license?: string;
      term?: string;
      version?: string;
    },
  ) => {
    if (!loadedIdRef.current) return;
    const query: Record<string, string> = {};
    if (filter.term) query.q = filter.term;
    if (filter.severity) query.severity = filter.severity;
    if (filter.tier) query.tier = filter.tier;
    if (filter.license) query.license = filter.license;
    // Disambiguates a "View in Dependencies" jump when the same package name
    // resolves to two different versions in the tree (findPathToRef then
    // requires the exact version instead of landing on the first name match).
    if (filter.version) query.version = filter.version;
    window.location.hash = scanHash(loadedIdRef.current, section, query);
  };

  // A section changed its own filters. The hash is replaced rather than pushed:
  // every keystroke in a search box would otherwise become a history entry, and
  // replaceState fires no hashchange, so the router does not re-run and the
  // table keeps the state it just reported.
  const handleQueryChange = useCallback(
    (query: RouteQuery) => {
      const id = loadedIdRef.current;
      if (!id) return;
      const next = scanHash(id, activeSectionRef.current, query);
      if (next === window.location.hash) return;
      window.history.replaceState(null, "", next);
    },
    [],
  );

  // The match review moved to another tab or item. A click is a navigation of
  // its own; auto-advance and the keyboard replace the address, which fires no
  // hashchange, so the state is set here too.
  const handleMatchNavigate = useCallback((item: string | undefined, tab: MatchState, replace: boolean) => {
    const id = loadedIdRef.current;
    if (!id) return;
    // Only while that screen is the one open: replacing must not bring it back.
    const here = parseHash(window.location.hash);
    if (replace && !(here.kind === "scan" && here.id === id && here.section === "matches")) return;
    const next = scanHash(id, "matches", { tab }, item);
    if (!replace) {
      window.location.hash = next;
      return;
    }
    window.history.replaceState(null, "", next);
    setSectionItem(item);
    setSectionQuery({ tab });
  }, []);
  // A saved decision or a reviewed SBOM changes what every count reads from.
  const handleResultPatch = useCallback((patch: Partial<DoneEvent>, scanId?: string) => {
    if (scanId && scanId !== loadedIdRef.current) return;
    setResult((r) => (r ? { ...r, ...patch } : r));
  }, []);

  // A long component list arrives cut; the rest is read once the scan is on
  // screen, so that every list, filter and count covers the whole SBOM.
  const resultSbom = result?.sbom;
  useEffect(() => {
    const id = loadedIdRef.current;
    if (!result || !id || !resultSbom?.truncated) return;
    const abort = new AbortController();
    void withAllComponents(id, result, abort.signal).then((full) => {
      if (abort.signal.aborted || full === result) return;
      setResult((r) => (r && r.sbom === resultSbom ? { ...r, sbom: full.sbom } : r));
    });
    return () => abort.abort();
    // Only the SBOM summary matters; other parts of the result change on their own.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [resultSbom]);

  const isHome = status === "idle";
  // When the open scan was made, from the scan list (the result payload itself
  // carries no timestamp). Absent until the list has the scan.
  const generatedAt = recent.find((s) => s.id === loadedIdRef.current)?.generatedAt;
  // Every entry point into the Lookup screen (this hash, the top-bar icon,
  // the GlobalSearch row) is gated the same way: the server won't make
  // outbound requests when externalLookup is off, and the static demo has no
  // server to ask at all.
  const lookupEnabled = Boolean(capabilities.externalLookup) && !IS_STATIC_DEMO;
  // A failed run can be retried as-is only when its params carry no single-use
  // upload token or stashed credential (those are consumed on first use).
  const retryParams = lastParamsRef.current;
  // The image is in place: run the same scan again, or, when its input was a
  // one-shot upload, say so and let the user start it again from the form.
  const androidReady = () => {
    setAndroidNeed(null);
    if (retryParams && canReplayScan(retryParams)) {
      run(retryParams);
      return;
    }
    setScanError(t("androidSdk.builtRerun"));
    setScanErrorKey(null);
    setStatus("error");
  };
  const androidSkip = () => {
    setAndroidNeed(null);
    setScanError(t("androidSdk.skipped"));
    setScanErrorKey(null);
    setStatus("error");
  };
  const canRetry = Boolean(
    retryParams &&
      !retryParams.token &&
      !retryParams.cred &&
      !retryParams.scanossCred,
  );

  // The scan on screen, by project and version (never its run id when the scan
  // list or its settings can name it). A live scan uses the form's values.
  const loadedId = loadedIdRef.current;
  const projectInfo: ProjectName | undefined = opening
    ? undefined
    : loadedId
      ? scanProjectName(
          loadedId,
          recent,
          result?.scanConfig ??
            (liveProject ? { project: liveProject.name, version: liveProject.version } : null),
        )
      : liveProject;
  // Which navigation entry is the current page.
  const navCurrent: NavPlace =
    opening || result
      ? activeSection
      : !isHome
        ? null
        : homeView === "lookup"
          ? null
          : homeView;
  const onHomeScreen = isHome && !opening && homeView === "recent";

  // The browser tab names the screen, then the scan, then the app.
  const scanLabel = projectText(projectInfo);
  const pageTitle = opening
    ? t("appTitle")
    : result && scanLabel
      ? t("shell.scanPageTitle", { section: t(`nav.${activeSection}`), scan: scanLabel, app: t("appTitle") })
      : !isHome
        ? // A scan is running: its name, or "in progress" when it has none yet.
          t("shell.pageTitle", { page: scanLabel || t("shell.scanRunning"), app: t("appTitle") })
        : t("shell.pageTitle", {
            page:
              homeView === "new"
                ? t("shell.newScan")
                : homeView === "lookup"
                  ? t("nav.lookupTitle")
                  : t("recent.title"),
            app: t("appTitle"),
          });
  useEffect(() => {
    document.title = pageTitle;
  }, [pageTitle]);

  // "Report a problem" for the scan on screen, succeeded or failed: the help menu
  // and the failed-scan banner open one dialog that shows the summary in full.
  // The read-only demo has no server to build it, so the help menu keeps the
  // plain link to the issue form there.
  const [reportOpen, setReportOpen] = useState(false);
  const reportable = Boolean(result) && !opening && !IS_STATIC_DEMO;
  const reportScanKey = result?.id ?? loadedIdRef.current ?? "";
  // The control that opened the dialog, so focus goes back to it on close.
  const reportReturnRef = useRef<HTMLElement | null>(null);
  const openReport = (trigger?: HTMLElement | null) => {
    reportReturnRef.current = trigger ?? document.querySelector<HTMLElement>('[data-testid="help-menu"]');
    setReportOpen(true);
  };
  // The dialog belongs to the scan on screen: leaving it (home, another scan,
  // a scan starting) closes the dialog rather than carrying it over.
  useEffect(() => {
    setReportOpen(false);
  }, [reportable, reportScanKey]);

  return (
    <AppShell
      scan={scan}
      current={navCurrent}
      activeScanId={opening ? null : loadedId}
      recent={recentLinks}
      onDeleteRecent={setPendingDelete}
      version={capabilities.version}
      onReportProblem={reportable ? () => openReport() : undefined}
      counts={opening ? undefined : counts}
      homeHref={homeHash()}
      showHomeLink={!onHomeScreen}
      hideTopBarNewScan={onHomeScreen || (isHome && !opening && homeView === "new")}
      lookupCurrent={isHome && !opening && homeView === "lookup"}
      lookupHref={lookupEnabled ? lookupHash() : undefined}
      onLookup={lookupEnabled ? goToLookup : undefined}
      onNewScan={goToNewScan}
      loadingSections={Boolean(opening) || status === "running"}
      // The two columns of code need the width; the reader can open it again.
      compactNav={!opening && activeSection === "matches" && Boolean(result?.scanoss?.reviewData)}
      project={isHome && !result ? undefined : projectInfo}
      projectHref={loadedId && !opening ? scanHash(loadedId) : undefined}
      search={
        result && !opening
          ? (width: number) => (
              <GlobalSearch
                result={result}
                width={width}
                onPick={handleSearchPick}
                onLookup={lookupEnabled ? handleLookupPick : undefined}
              />
            )
          : undefined
      }
      onRescan={
        result?.scanConfig && !opening ? () => handleRescan(result.scanConfig!) : undefined
      }
    >
      {opening ? (
        <div
          role="status"
          data-testid="scan-opening"
          style={{
            display: "flex",
            alignItems: "center",
            gap: "var(--base-size-8)",
            color: "var(--fgColor-muted)",
          }}
        >
          <Spinner size="small" srText={null} />
          {t("shell.openingScan")}
        </div>
      ) : isHome ? (
        <div className={homeView === "recent" ? "" : "mx-auto max-w-6xl"}>
          {homeView === "recent" ? (
            <RecentScans
              scans={recent}
              newHref={newHash()}
              onDelete={setPendingDelete}
              loading={!recentLoaded}
              outputDir={capabilities.outputHostDir || capabilities.hostDir}
            />
          ) : homeView === "lookup" ? (
            <ExternalLookup query={sectionQuery} onQueryChange={handleLookupQueryChange} />
          ) : declaring ? (
            <DeclareFlow
              params={declaring.params}
              saved={declaring.saved}
              onCancel={() => setDeclaring(null)}
              onStart={(params) => {
                setDeclaring(null);
                run(params);
              }}
            />
          ) : (
            <NewScan
              running={false}
              capabilities={capabilities}
              onRun={run}
              initialConfig={pendingRescan}
              focusField={pendingFocus}
              onConfigConsumed={() => {
                setPendingRescan(null);
                setPendingFocus(null);
              }}
            />
          )}
        </div>
      ) : !result ? (
        <>
        <ScanRunning
          logs={logs}
          waiting={waiting}
          status={status === "error" ? "error" : "running"}
          projectLabel={projectText(projectInfo) || undefined}
          errorMessage={scanError}
          errorKey={scanErrorKey}
          newScanHref={newHash()}
          onNewScan={goToNewScan}
          deepCveEnabled={runDeepCve}
          onRetry={
            canRetry && retryParams ? () => run(retryParams) : undefined
          }
          onCancel={() => {
            // Stopped by id, so a cancel from a joined tab works the same as
            // from the one that started it; the server stops it once.
            const id = runningIdRef.current;
            if (id) {
              void cancelScan(id);
              noteScanStopping(id);
            }
            closeStream();
            resetToHome();
            setHomeView("new");
            if (window.location.hash !== newHash()) window.history.replaceState(null, "", newHash());
          }}
        />
        {androidNeed && (
          <AndroidSdkDialog
            need={androidNeed}
            capabilityBuild={capabilities.androidSdkBuild}
            version={capabilities.version}
            onReady={androidReady}
            onSkip={androidSkip}
          />
        )}
        </>
      ) : (
        <div
          className={`space-y-6 ${
            TWO_COLUMN_SECTIONS.has(activeSection)
              ? "[&>*:not(:first-child)]:max-w-6xl 2xl:[&>*:not(:first-child)]:max-w-none"
              : WIDE_SECTIONS.has(activeSection)
                ? ""
                : "[&>*:not(:first-child)]:max-w-6xl"
          }`}
        >
          <ResultHeader
            name={projectInfo?.name}
            version={projectInfo?.version}
            kind={t(scanKindKey(scan.isAiScan, result))}
            generatedAt={generatedAt}
            status={
              !result.ok
                ? "failed"
                : hasIncompleteSteps(result.sbom?.pipelineStepsFailed, result.sbom?.pipelineStepsFailedMore)
                  ? "partial"
                  : "ok"
            }
            title={t(`nav.${activeSection}`)}
            projectTitle={activeSection === "overview"}
            components={result.sbom?.components}
            fileEntries={result.sbom?.fileEntries}
            scanTarget={result.sbom?.scanTarget}
            extra={activeSection === "overview" ? <OverviewHeaderLines result={result} /> : undefined}
            actions={
              (activeSection === "overview" || activeSection === "artifacts") &&
              result.results.length > 0 ? (
                <Button
                  as="a"
                  href={downloadAllUrl(loadedIdRef.current)} // null falls back to the latest run
                  download
                  leadingVisual={DownloadIcon}
                  onClick={() => toast(t("result.downloadStarted"))}
                >
                  {t("result.downloadAll")}
                </Button>
              ) : activeSection === "vulnerabilities" && result.security ? (
                // The Vulnerabilities screen puts its file actions here.
                <span id={VULN_ACTIONS_SLOT} className="bl-inline bl-wrap" />
              ) : activeSection === "matches" && result.scanoss?.reviewData ? (
                // The match review puts its actions here.
                <span id={MATCH_ACTIONS_SLOT} className="bl-inline bl-wrap" />
              ) : activeSection === "conformance" && conformanceReports(result.results).length > 0 ? (
                // The Conformance screen puts its report downloads here.
                <span id={CONFORMANCE_ACTIONS_SLOT} className="bl-cf-actions" />
              ) : undefined
            }
          />

          <ResultSection
            section={activeSection}
            result={result}
            scanId={loadedIdRef.current}
            recent={recent}
            generatedAt={generatedAt}
            query={sectionQuery}
            onQueryChange={handleQueryChange}
            onPick={handleFilterPick}
            // An on-demand SPDX export adds an artifact after the scan ended, so
            // fold the refreshed listing into the result every count reads from.
            onResultsChange={(files) =>
              setResult((r) => (r ? { ...r, results: files } : r))
            }
            // Saving an AI declaration also refreshes the SPDX 3.0.1 summary.
            onResultPatch={handleResultPatch}
            item={sectionItem}
            onMatchNavigate={handleMatchNavigate}
            // A service declared after the scan reaches the CycloneDX SBOM
            // only from a new scan; the SPDX 3.0.1 band offers the re-scan.
            onRescan={
              result.scanConfig && !IS_STATIC_DEMO ? () => handleRescan(result.scanConfig!) : undefined
            }
            onRescanWithLicense={
              result.scanConfig && !IS_STATIC_DEMO
                ? () => handleRescan(result.scanConfig!, "license")
                : undefined
            }
            onReportProblem={reportable ? (trigger) => openReport(trigger) : undefined}
          />

          {/* The run log is reference material for the run you just watched.
              A scan re-opened from history has no logs (logs is reset on load),
              so don't show an empty disclosure — only render while running or
              when there is something to show. */}
          {activeSection === "overview" &&
            (status === "running" || logs.length > 0) && (
              <ProgressLog logs={logs} status={status} collapsible />
            )}

        </div>
      )}

      {reportOpen && reportable && (
        <ReportProblemDialog
          // A new scan on screen gets its own summary, not the last one's.
          key={result?.id ?? loadedIdRef.current ?? "none"}
          scanId={result?.id ?? loadedIdRef.current}
          errorMessage={scanError}
          returnFocusRef={reportReturnRef}
          onClose={() => setReportOpen(false)}
        />
      )}

      {/* Fixed-position overlay, so it renders the same wherever it sits in the
          tree — kept here to cover both the home and the result screens. */}
      <ConfirmDialog
        open={pendingDelete !== null}
        title={t("recent.confirmDeleteTitle")}
        description={deleteBody}
        confirmLabel={t("recent.delete")}
        destructive
        onConfirm={confirmDelete}
        onCancel={() => setPendingDelete(null)}
      />
    </AppShell>
  );
}
