// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  absoluteFileUrl,
  ApiError,
  buildAndroidSdkImage,
  deleteScan,
  errorCodeOf,
  describeUploadError,
  downloadAllUrl,
  fileUrl,
  exportSpdx,
  exportSpdx3,
  exportVex,
  fetchSpdx3Map,
  importVex,
  applyMatchDecisions,
  makeDeclarationTemplate,
  saveAiDeclaration,
  formSourceOf,
  getCapabilities,
  getDiagnostics,
  getProjectInfo,
  scanExists,
  listScans,
  loadScan,
  withAllComponents,
  componentRows,
  saveVexVerdict,
  stashGitCred,
  startScan,
  uploadFile,
  SOURCE_TYPES,
  type DoneEvent,
  type ScanHandlers,
  type ScanParams,
  type ScanProgress,
} from "./api";

// ---------------------------------------------------------------------------
// Pure URL builders
// ---------------------------------------------------------------------------
describe("URL builders", () => {
  it("fileUrl scopes by run id and encodes the artifact name", () => {
    expect(fileUrl("run_1.0", "app_1.0_bom.json")).toBe(
      "/file?id=run_1.0&name=app_1.0_bom.json",
    );
    expect(fileUrl("run_1.0", "a b&c.json")).toBe(
      "/file?id=run_1.0&name=a%20b%26c.json",
    );
    // No id falls back to the flat (legacy) name-only URL.
    expect(fileUrl(null, "app_1.0_bom.json")).toBe("/file?name=app_1.0_bom.json");
  });

  it("downloadAllUrl is the zip endpoint, scoped by id when given", () => {
    expect(downloadAllUrl()).toBe("/download-all");
    expect(downloadAllUrl("run_1.0")).toBe("/download-all?id=run_1.0");
  });

  it("absoluteFileUrl prefixes the window origin", () => {
    vi.stubGlobal("window", { location: { origin: "https://host:8080" } });
    expect(absoluteFileUrl("run_1.0", "x.json")).toBe(
      "https://host:8080/file?id=run_1.0&name=x.json",
    );
    vi.unstubAllGlobals();
  });
});

// ---------------------------------------------------------------------------
// fetch-backed network functions
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// Upload-error mapping (pure): raw error text never becomes the headline
// ---------------------------------------------------------------------------
describe("describeUploadError", () => {
  it("maps 413 to the too-large message with no raw detail", () => {
    expect(describeUploadError(new ApiError("file too large for zip", 413))).toEqual({
      key: "source.uploadErrorTooLarge",
    });
  });

  it("maps 5xx to the server message, keeping the detail as fine print", () => {
    expect(describeUploadError(new ApiError("upload failed (500)", 500))).toEqual({
      key: "source.uploadErrorServer",
      detail: "upload failed (500)",
    });
  });

  it("maps other 4xx to the rejected message with the server detail", () => {
    expect(describeUploadError(new ApiError("unsupported kind", 400))).toEqual({
      key: "source.uploadErrorRejected",
      detail: "unsupported kind",
    });
  });

  it("names an unreadable supplier SBOM by the server's code, keeping the detail", () => {
    expect(describeUploadError(new ApiError("The uploaded SBOM file is empty (0 bytes).", 422, "SBOM_FILE_EMPTY"))).toEqual({
      key: "source.uploadErrorSbomEmpty",
      detail: "The uploaded SBOM file is empty (0 bytes).",
    });
    expect(describeUploadError(new ApiError("cut", 422, "SBOM_JSON_TRUNCATED")).key).toBe("source.uploadErrorSbomTruncated");
    expect(describeUploadError(new ApiError("text", 422, "SBOM_NOT_RECOGNIZED")).key).toBe("source.uploadErrorSbomNotRecognized");
  });

  it("ignores an unknown code and falls back to the status", () => {
    expect(describeUploadError(new ApiError("x", 422, "SOMETHING_ELSE")).key).toBe("source.uploadErrorRejected");
  });

  it("maps a fetch network failure (TypeError) to the unreachable message", () => {
    expect(describeUploadError(new TypeError("Failed to fetch"))).toEqual({
      key: "source.uploadErrorNetwork",
    });
  });

  it("falls back to the server message for unknown errors", () => {
    expect(describeUploadError(new Error("boom"))).toEqual({
      key: "source.uploadErrorServer",
      detail: "boom",
    });
    expect(describeUploadError("weird")).toEqual({
      key: "source.uploadErrorServer",
      detail: undefined,
    });
  });
});

describe("network functions", () => {
  let fetchMock: ReturnType<typeof vi.fn>;

  const ok = (body: unknown) => ({ ok: true, json: async () => body });
  const fail = (status = 500, body?: unknown) => ({
    ok: false,
    status,
    json: async () => body ?? {},
  });

  beforeEach(() => {
    fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
  });
  afterEach(() => vi.unstubAllGlobals());

  /** Minimal XMLHttpRequest stand-in: this suite runs in node, which has none. */
  function stubXhr() {
    const handlers: Record<string, (e?: unknown) => void> = {};
    const uploadHandlers: Record<string, (e: unknown) => void> = {};
    const xhr = {
      method: "",
      url: "",
      body: undefined as unknown,
      status: 0,
      responseText: "",
      responseType: "",
      upload: {
        addEventListener: (type: string, fn: (e: unknown) => void) => {
          uploadHandlers[type] = fn;
        },
      },
      open(method: string, url: string) {
        this.method = method;
        this.url = url;
      },
      addEventListener(type: string, fn: (e?: unknown) => void) {
        handlers[type] = fn;
      },
      send(body: unknown) {
        this.body = body;
      },
      progress(loaded: number, total: number, lengthComputable = true) {
        uploadHandlers.progress?.({ loaded, total, lengthComputable });
      },
      finish(status: number, responseText: string) {
        this.status = status;
        this.responseText = responseText;
        handlers.load?.();
      },
      fail() {
        handlers.error?.();
      },
    };
    vi.stubGlobal(
      "XMLHttpRequest",
      function XMLHttpRequestStub(this: unknown) {
        return xhr;
      } as unknown as typeof XMLHttpRequest,
    );
    return xhr;
  }

  // uploadFile is the one call that does not go through fetch: it needs the
  // upload progress only XHR reports. The request it builds is the same
  // multipart POST fetch sent, which is what these assert.
  it("uploadFile POSTs multipart with the kind in query and body", async () => {
    const xhr = stubXhr();
    const file = new File(["data"], "a.zip");
    const pending = uploadFile(file, "zip");
    xhr.finish(200, JSON.stringify({ token: "T1", filename: "a.zip" }));
    expect(await pending).toEqual({ token: "T1", filename: "a.zip" });
    expect(xhr.method).toBe("POST");
    expect(xhr.url).toBe("/upload?kind=zip");
    expect(xhr.body).toBeInstanceOf(FormData);
    expect((xhr.body as FormData).get("kind")).toBe("zip");
  });

  it("uploadFile throws an ApiError carrying the status and server message", async () => {
    const xhr = stubXhr();
    const pending = uploadFile(new File([""], "a"), "zip").catch((e) => e);
    xhr.finish(413, JSON.stringify({ error: "too big" }));
    const err = await pending;
    expect(err).toBeInstanceOf(ApiError);
    expect(err.status).toBe(413);
    expect(err.message).toBe("too big");
  });

  it("uploadFile reports progress as a percentage", async () => {
    const xhr = stubXhr();
    const seen: number[] = [];
    const pending = uploadFile(new File([""], "a"), "zip", (p) => seen.push(p));
    xhr.progress(25, 100);
    xhr.progress(100, 100);
    // A body of unknown length reports nothing rather than a made-up number.
    xhr.progress(1, 0, false);
    xhr.finish(200, JSON.stringify({ token: "T", filename: "a" }));
    await pending;
    expect(seen).toEqual([25, 100]);
  });

  it("uploadFile turns a dropped connection into an ApiError", async () => {
    const xhr = stubXhr();
    const pending = uploadFile(new File([""], "a"), "zip").catch((e) => e);
    xhr.fail();
    const err = await pending;
    expect(err).toBeInstanceOf(ApiError);
    expect(err.status).toBe(0);
  });

  it("stashGitCred POSTs a JSON token and returns the credId", async () => {
    fetchMock.mockResolvedValue(ok({ credId: "C9" }));
    const res = await stashGitCred("ghp_secret");
    expect(res).toEqual({ credId: "C9" });
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("/git-cred");
    expect(init.method).toBe("POST");
    expect(init.headers["Content-Type"]).toBe("application/json");
    expect(JSON.parse(init.body)).toEqual({ token: "ghp_secret" });
  });

  it("saveVexVerdict sends purl alone, dropping pkg/installed, when the vuln has one", async () => {
    fetchMock.mockResolvedValue(
      ok({
        ok: true,
        verdict: { cve: "CVE-1", state: "fixed", purl: "pkg:npm/foo@1.0" },
      }),
    );
    await saveVexVerdict("scan_1.0", {
      cve: "CVE-1",
      state: "fixed",
      purl: "pkg:npm/foo@1.0",
      // A caller that still passes these (e.g. forwarding the whole VulnItem)
      // must not have them leak into the request once a purl is present.
      pkg: "unrelated",
      installed: "9.9.9",
    });
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("/vex-verdict?id=scan_1.0");
    expect(init.method).toBe("POST");
    expect(JSON.parse(init.body)).toEqual({
      cve: "CVE-1",
      state: "fixed",
      detail: undefined,
      purl: "pkg:npm/foo@1.0",
    });
  });

  it("saveVexVerdict falls back to pkg+installed when there is no purl", async () => {
    fetchMock.mockResolvedValue(ok({ ok: true, verdict: { cve: "CVE-2", state: "affected" } }));
    await saveVexVerdict("scan_1.0", {
      cve: "CVE-2",
      state: "affected",
      pkg: "bar",
      installed: "2.0",
    });
    const [, init] = fetchMock.mock.calls[0];
    expect(JSON.parse(init.body)).toEqual({
      cve: "CVE-2",
      state: "affected",
      detail: undefined,
      pkg: "bar",
      installed: "2.0",
    });
  });

  it("saveVexVerdict throws an ApiError carrying the server's message on rejection", async () => {
    fetchMock.mockResolvedValue(fail(400, { error: "bad state" }));
    await expect(
      saveVexVerdict("scan_1.0", { cve: "CVE-1", state: "affected", pkg: "bar", installed: "1.0" }),
    ).rejects.toMatchObject({ message: "bad state", status: 400 });
  });

  it("getCapabilities returns the payload, or a safe default on failure", async () => {
    fetchMock.mockResolvedValue(ok({ firmware: true, docker: true, aibom: true }));
    expect(await getCapabilities()).toMatchObject({ firmware: true, aibom: true });

    fetchMock.mockResolvedValue(fail(404));
    expect(await getCapabilities()).toEqual({ firmware: false, scanoss: false, docker: true });

    fetchMock.mockRejectedValue(new Error("network"));
    expect(await getCapabilities()).toEqual({ firmware: false, scanoss: false, docker: true });
  });

  it("applyMatchDecisions posts the file and reports a refusal as an outcome", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({ ok: true, status: 200, json: async () => ({ file: "p_bom.reviewed.json", matched: 1, leftOut: 1, pending: 0 }) })
      .mockResolvedValueOnce({ ok: false, status: 422, json: async () => ({}) });
    vi.stubGlobal("fetch", fetchMock);
    expect(await applyMatchDecisions("p 1", "[]")).toEqual({ ok: true, file: "p_bom.reviewed.json", matched: 1, leftOut: 1, pending: 0 });
    expect(fetchMock.mock.calls[0][0]).toBe("/match-decisions?id=p%201");
    expect(await applyMatchDecisions("p", "[]")).toEqual({ ok: false, status: 422 });
  });

  it("importVex posts the document text and reports the outcome instead of throwing", async () => {
    const good = {
      imported: 1,
      unmatched: 2,
      ignored: 0,
      source: "acme 2.0",
      statements: [{ cve: "CVE-2024-1", state: "not_affected", purl: "pkg:npm/foo@1.0" }],
      results: [],
    };
    fetchMock.mockResolvedValue(ok(good));
    expect(await importVex("app_1.0", '{"bomFormat":"CycloneDX"}')).toEqual({ ok: true, ...good });
    expect(fetchMock.mock.calls[0][0]).toBe("/vex-import?id=app_1.0");
    expect(fetchMock.mock.calls[0][1]).toMatchObject({ method: "POST", body: '{"bomFormat":"CycloneDX"}' });

    // A refusal carries its reason; a 409 also names the two products.
    fetchMock.mockResolvedValue({
      ok: false,
      status: 409,
      json: async () => ({ error: "different product", vexProduct: "b 1", scanProduct: "a 1" }),
    });
    expect(await importVex("app_1.0", "{}")).toEqual({
      ok: false,
      status: 409,
      error: "different product",
      vexProduct: "b 1",
      scanProduct: "a 1",
    });

    fetchMock.mockRejectedValue(new Error("network"));
    expect(await importVex("app_1.0", "{}")).toMatchObject({ ok: false, status: 0 });
  });

  it("exportVex builds by id, and returns null on any failure", async () => {
    const payload = {
      name: "app_1.0_vex.cdx.json",
      exported: 2,
      skipped: 1,
      results: [{ name: "app_1.0_vex.cdx.json", size: 10 }],
    };
    fetchMock.mockResolvedValue(ok(payload));
    expect(await exportVex("app_1.0")).toEqual(payload);
    expect(fetchMock.mock.calls[0][0]).toBe("/vex-export?id=app_1.0");

    // 404 (no judgement recorded yet) and a network error both fall back to null
    // so the caller can say "nothing to export" instead of throwing at the user.
    fetchMock.mockResolvedValue(fail(404));
    expect(await exportVex("app_1.0")).toBeNull();
    fetchMock.mockRejectedValue(new Error("network"));
    expect(await exportVex("app_1.0")).toBeNull();
  });

  it("exportSpdx3 and the declaration template build by id, and return null on any failure", async () => {
    const written = {
      name: "m_1.0_bom.spdx3.json",
      results: [{ name: "m_1.0_bom.spdx3.json", size: 10 }],
      spdx3: { draft: true, counts: { missingRequired: 2 }, name: "m_1.0_bom.spdx3.json", check: "m_1.0_spdx3-check.json" },
    };
    fetchMock.mockResolvedValue(ok(written));
    expect(await exportSpdx3("m_1.0")).toEqual({ ok: true, ...written });
    expect(fetchMock.mock.calls[0][0]).toBe("/spdx3-export?id=m_1.0");
    // The cause comes back with the failure: "no model" and "converter failed"
    // read differently on screen.
    fetchMock.mockResolvedValue(fail(409, { error: "this scan holds no AI model or dataset" }));
    expect(await exportSpdx3("m_1.0")).toEqual({
      ok: false,
      status: 409,
      error: "this scan holds no AI model or dataset",
      reasons: undefined,
    });
    fetchMock.mockRejectedValue(new Error("network"));
    expect(await exportSpdx3("m_1.0")).toMatchObject({ ok: false, status: 0 });

    fetchMock.mockResolvedValue(ok({ name: "m_1.0_ai-declaration.template.json", results: [] }));
    expect(await makeDeclarationTemplate("m 1")).toMatchObject({ name: "m_1.0_ai-declaration.template.json" });
    expect(fetchMock.mock.calls.at(-1)?.[0]).toBe("/ai-declaration-template?id=m%201");
    fetchMock.mockRejectedValue(new Error("network"));
    expect(await makeDeclarationTemplate("m_1.0")).toBeNull();
    expect(await fetchSpdx3Map()).toBeNull();
  });

  it("saveAiDeclaration posts the declaration and reports a refusal with its reasons", async () => {
    const written = { name: "m_1.0_bom.spdx3.json", results: [], spdx3: null };
    fetchMock.mockResolvedValue(ok(written));
    const decl = { schema: "bomlens-ai-declaration/1" };
    expect(await saveAiDeclaration("m_1.0", decl)).toEqual({ ok: true, ...written });
    expect(fetchMock.mock.calls[0][0]).toBe("/ai-declaration?id=m_1.0");
    expect(fetchMock.mock.calls[0][1]).toMatchObject({ method: "POST", body: JSON.stringify(decl) });

    fetchMock.mockResolvedValue({
      ok: false,
      status: 422,
      json: async () => ({ error: "declaration refused", reasons: ["model.license: unknown field", 7] }),
    });
    expect(await saveAiDeclaration("m_1.0", decl)).toEqual({
      ok: false,
      status: 422,
      error: "declaration refused",
      reasons: ["model.license: unknown field", "7"],
    });

    fetchMock.mockResolvedValue(fail(409));
    expect(await saveAiDeclaration("m_1.0", decl)).toMatchObject({ ok: false, status: 409, reasons: undefined });
    fetchMock.mockRejectedValue(new Error("network"));
    expect(await saveAiDeclaration("m_1.0", decl)).toMatchObject({ ok: false, status: 0 });
  });

  it("exportSpdx converts by id, and returns null on any failure", async () => {
    const payload = {
      name: "app_1.0_bom.spdx.json",
      results: [{ name: "app_1.0_bom.spdx.json", size: 10 }],
    };
    fetchMock.mockResolvedValue(ok(payload));
    expect(await exportSpdx("app_1.0")).toEqual(payload);
    expect(fetchMock.mock.calls[0][0]).toBe("/spdx-export?id=app_1.0");

    // 503 (no syft, no docker) and a network error both fall back to null so the
    // caller can say "export unavailable" instead of throwing at the user.
    fetchMock.mockResolvedValue(fail(503));
    expect(await exportSpdx("app_1.0")).toBeNull();
    fetchMock.mockRejectedValue(new Error("network"));
    expect(await exportSpdx("app_1.0")).toBeNull();
  });

  it("listScans returns the array, or [] on any failure", async () => {
    const scans = [{ id: "s1", project: "p", version: "1" }];
    fetchMock.mockResolvedValue(ok(scans));
    expect(await listScans()).toEqual(scans);
    expect(fetchMock.mock.calls[0][0]).toBe("/scans");

    fetchMock.mockResolvedValue(fail());
    expect(await listScans()).toEqual([]);
    fetchMock.mockRejectedValue(new Error("x"));
    expect(await listScans()).toEqual([]);
  });

  it("loadScan fetches by id and returns null when gone", async () => {
    fetchMock.mockResolvedValue(ok({ ok: true }));
    expect(await loadScan("app 1")).toMatchObject({ ok: true });
    expect(fetchMock.mock.calls[0][0]).toBe("/scan?id=app%201");

    fetchMock.mockResolvedValue(fail(404));
    expect(await loadScan("gone")).toBeNull();
  });

  it("a stopped request ends as no scan, or as the list on hand", async () => {
    fetchMock.mockImplementation((_url: string, init?: RequestInit) =>
      new Promise((_resolve, reject) => {
        const stop = () => reject(new DOMException("stopped", "AbortError"));
        if (init?.signal?.aborted) stop();
        else init?.signal?.addEventListener("abort", stop);
        if (!init?.signal) reject(new Error("the request cannot be stopped"));
      }),
    );
    const abort = new AbortController();
    const cut = { sbom: { components: 3, componentList: [], truncated: true } } as unknown as DoneEvent;
    const answers = Promise.all([loadScan("a", abort.signal), withAllComponents("a", cut, abort.signal)]);
    abort.abort();
    expect(await answers).toEqual([null, cut]);
    expect(fetchMock.mock.calls.map(([, init]) => init?.signal)).toEqual([abort.signal, abort.signal]);
  });

  it("deleteScan POSTs and reports ok/failure", async () => {
    fetchMock.mockResolvedValue({ ok: true });
    expect(await deleteScan("s1")).toBe(true);
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("/scan-delete?id=s1");
    expect(init.method).toBe("POST");

    fetchMock.mockResolvedValue({ ok: false });
    expect(await deleteScan("s1")).toBe(false);
    fetchMock.mockRejectedValue(new Error("x"));
    expect(await deleteScan("s1")).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// startScan (EventSource)
// ---------------------------------------------------------------------------
class FakeEventSource {
  static last: FakeEventSource | undefined;
  url: string;
  closed = false;
  onerror: (() => void) | null = null;
  private listeners = new Map<string, (e: unknown) => void>();
  constructor(url: string) {
    this.url = url;
    FakeEventSource.last = this;
  }
  addEventListener(type: string, fn: (e: unknown) => void) {
    this.listeners.set(type, fn);
  }
  close() {
    this.closed = true;
  }
  emit(type: string, data?: string) {
    this.listeners.get(type)?.({ data } as MessageEvent);
  }
}

function handlers(): ScanHandlers & {
  logs: string[];
  done: DoneEvent[];
  errors: (string | undefined)[];
  errorKeys: (string | null | undefined)[];
  progress: ScanProgress[];
} {
  const logs: string[] = [];
  const done: DoneEvent[] = [];
  const errors: (string | undefined)[] = [];
  const errorKeys: (string | null | undefined)[] = [];
  const progress: ScanProgress[] = [];
  return {
    logs, done, errors, errorKeys, progress,
    onLog: (l) => logs.push(l),
    onDone: (d) => done.push(d),
    onError: (m, k) => {
      errors.push(m);
      errorKeys.push(k);
    },
    onProgress: (p) => progress.push(p),
  };
}

const PARAMS: ScanParams = {
  project: "app",
  version: "1.0",
  source: "git-url",
  target: "https://example.com/r.git",
  notice: true,
  security: true,
  deepLicense: false,
  identifyVendored: false,
  byteStable: false,
  deepCve: false,
};

describe("startScan", () => {
  beforeEach(() => vi.stubGlobal("EventSource", FakeEventSource));
  afterEach(() => vi.unstubAllGlobals());

  it("sends the branch, tag or commit of a git scan", () => {
    startScan({ ...PARAMS, gitRef: "v1.2.0" }, handlers());
    const qs = new URLSearchParams(FakeEventSource.last!.url.split("?")[1]);
    expect(qs.get("git_ref")).toBe("v1.2.0");
  });

  it("sends the partial match option", () => {
    startScan({ ...PARAMS, identifyVendored: true, matchPartial: true }, handlers());
    const qs = new URLSearchParams(FakeEventSource.last!.url.split("?")[1]);
    expect(qs.get("match_partial")).toBe("true");
  });

  it("sends the Hugging Face model lookup option", () => {
    startScan({ ...PARAMS, resolveModels: true }, handlers());
    const qs = new URLSearchParams(FakeEventSource.last!.url.split("?")[1]);
    expect(qs.get("resolve_models")).toBe("true");
  });

  it("sends the excluded paths one per line", () => {
    startScan({ ...PARAMS, exclude: ["vendor/legacy", "test/fixtures"] }, handlers());
    const qs = new URLSearchParams(FakeEventSource.last!.url.split("?")[1]);
    expect(qs.get("exclude")).toBe("vendor/legacy\ntest/fixtures");
  });

  it("builds the scan-stream query from params", () => {
    startScan(PARAMS, handlers());
    const url = FakeEventSource.last!.url;
    expect(url.startsWith("/scan-stream?")).toBe(true);
    const qs = new URLSearchParams(url.split("?")[1]);
    expect(qs.get("project")).toBe("app");
    expect(qs.get("version")).toBe("1.0");
    expect(qs.get("source")).toBe("git-url");
    expect(qs.get("target")).toBe("https://example.com/r.git");
    expect(qs.get("git_ref")).toBe("");
    expect(qs.get("security")).toBe("true");
    expect(qs.get("deep_license")).toBe("false");
    expect(qs.get("identify_vendored")).toBe("false");
    expect(qs.get("resolve_models")).toBe("false");
    expect(qs.has("includeOsv")).toBe(false);
    expect(qs.get("byte_stable")).toBe("false");
    expect(qs.get("deep_cve")).toBe("false");
    // Go reachability is opt-in: an absent flag is sent as false.
    expect(qs.get("reachability")).toBe("false");
  });

  it("sends as_source only when the scan keeps a root-filesystem-shaped folder as source", () => {
    startScan(PARAMS, handlers());
    expect(new URLSearchParams(FakeEventSource.last!.url.split("?")[1]).get("as_source")).toBe("");
    startScan({ ...PARAMS, asSource: true }, handlers());
    expect(new URLSearchParams(FakeEventSource.last!.url.split("?")[1]).get("as_source")).toBe("true");
  });

  it("sends the Go reachability toggle as the reachability flag", () => {
    startScan({ ...PARAMS, reachability: true }, handlers());
    const qs = new URLSearchParams(FakeEventSource.last!.url.split("?")[1]);
    expect(qs.get("reachability")).toBe("true");
  });

  it("sends the CPE index match as analyze_cpe_index, off when absent", () => {
    startScan({ ...PARAMS }, handlers());
    let qs = new URLSearchParams(FakeEventSource.last!.url.split("?")[1]);
    expect(qs.get("analyze_cpe_index")).toBe("false");
    startScan({ ...PARAMS, analyzeCpeIndex: true }, handlers());
    qs = new URLSearchParams(FakeEventSource.last!.url.split("?")[1]);
    expect(qs.get("analyze_cpe_index")).toBe("true");
  });

  it("sends the CycloneDX version as spec_version, empty when not chosen", () => {
    startScan({ ...PARAMS, specVersion: "1.7" }, handlers());
    let qs = new URLSearchParams(FakeEventSource.last!.url.split("?")[1]);
    expect(qs.get("spec_version")).toBe("1.7");
    startScan(PARAMS, handlers());
    qs = new URLSearchParams(FakeEventSource.last!.url.split("?")[1]);
    expect(qs.get("spec_version")).toBe("");
  });

  it("parses log lines (JSON and raw fallback)", () => {
    const h = handlers();
    startScan(PARAMS, h);
    const es = FakeEventSource.last!;
    es.emit("log", JSON.stringify("scanning..."));
    es.emit("log", "not-json{");
    expect(h.logs).toEqual(["scanning...", "not-json{"]);
  });

  it("forwards numeric progress and ignores malformed", () => {
    const h = handlers();
    startScan(PARAMS, h);
    const es = FakeEventSource.last!;
    es.emit("progress", JSON.stringify({ phase: "deepcve", percent: 42 }));
    es.emit("progress", "garbage");
    es.emit("progress", JSON.stringify({ phase: "x" })); // neither percent nor layers
    expect(h.progress).toEqual([{ phase: "deepcve", percent: 42 }]);
  });

  // The progress channel carries two shapes: a percent (deep CVE NVD check) and
  // layer counts (an image pull, which has no percent to report because a
  // non-TTY `docker pull` prints none). Widening it for the second must not
  // drop the first — the filter used to require a numeric percent, so a careless
  // widening either loses the CVE-DB bar or lets a malformed event render as 0%.
  it("forwards layer-count progress alongside percent progress", () => {
    const h = handlers();
    startScan(PARAMS, h);
    const es = FakeEventSource.last!;
    es.emit("progress", JSON.stringify({ phase: "pull", complete: 2, total: 5 }));
    es.emit("progress", JSON.stringify({ phase: "deepcve", percent: 7 }));
    es.emit("progress", JSON.stringify({ phase: "pull" })); // no counts either
    expect(h.progress).toEqual([
      { phase: "pull", complete: 2, total: 5 },
      { phase: "deepcve", percent: 7 },
    ]);
  });

  it("delivers the done event and closes the stream", () => {
    const h = handlers();
    startScan(PARAMS, h);
    const es = FakeEventSource.last!;
    const payload: DoneEvent = { ok: true, results: [], sbom: null, security: null };
    es.emit("done", JSON.stringify(payload));
    expect(h.done).toEqual([payload]);
    expect(es.closed).toBe(true);
  });

  it("surfaces a structured error event with its message", () => {
    const h = handlers();
    startScan(PARAMS, h);
    FakeEventSource.last!.emit(
      "error",
      JSON.stringify({ detail: "clone failed", key: null }),
    );
    expect(h.errors).toEqual(["clone failed"]);
    expect(h.errorKeys).toEqual([null]);
  });

  // The server classifies some failures (e.g. a git clone against a missing
  // or private repo) into an i18n key alongside the raw detail: both must
  // reach the handler so the UI can show a friendly headline with the detail
  // folded underneath.
  it("passes through a classified error's key alongside its detail", () => {
    const h = handlers();
    startScan(PARAMS, h);
    FakeEventSource.last!.emit(
      "error",
      JSON.stringify({ detail: "git clone failed: ...", key: "run.errorGitNotFoundOrPrivate" }),
    );
    expect(h.errors).toEqual(["git clone failed: ..."]);
    expect(h.errorKeys).toEqual(["run.errorGitNotFoundOrPrivate"]);
  });

  it("reads the code from either field, `code` first", () => {
    expect(errorCodeOf({ code: "A", errorCode: "B" })).toBe("A");
    expect(errorCodeOf({ errorCode: "B" })).toBe("B");
    expect(errorCodeOf({ code: null, errorCode: null })).toBeUndefined();
    const extras: unknown[] = [];
    startScan(PARAMS, { ...handlers(), onError: (_m, _k, extra) => extras.push(extra) });
    FakeEventSource.last!.emit("error", JSON.stringify({ detail: "d", key: null, errorCode: "SCAN_TARGET_NOT_VISIBLE" }));
    expect(extras).toEqual([{ code: "SCAN_TARGET_NOT_VISIBLE", errorCode: "SCAN_TARGET_NOT_VISIBLE" }]);
  });

  it("ignores a native (data-less) error event", () => {
    const h = handlers();
    startScan(PARAMS, h);
    FakeEventSource.last!.emit("error", undefined);
    expect(h.errors).toEqual([]);
  });

  it("reports onError when a connection drops before done", () => {
    const h = handlers();
    startScan(PARAMS, h);
    const es = FakeEventSource.last!;
    es.onerror!();
    expect(h.errors).toEqual([undefined]);
    expect(es.closed).toBe(true);
  });

  it("does not report onError when the connection drops after done", () => {
    const h = handlers();
    startScan(PARAMS, h);
    const es = FakeEventSource.last!;
    es.emit("done", JSON.stringify({ ok: true, results: [], sbom: null, security: null }));
    es.onerror!();
    expect(h.errors).toEqual([]);
  });
});

describe("buildAndroidSdkImage", () => {
  const status = (termsAccepted: boolean) => ({ ok: true, json: async () => ({ api: 34, termsAccepted }) });
  let fetchMock: ReturnType<typeof vi.fn>;
  beforeEach(() => {
    vi.stubGlobal("EventSource", FakeEventSource);
    fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
  });
  afterEach(() => vi.unstubAllGlobals());

  it("names a refused stream no-consent when the status says the terms are not on file", async () => {
    fetchMock.mockResolvedValue(status(false));
    const done: unknown[] = [];
    buildAndroidSdkImage(34, { onDone: (d) => done.push(d) });
    FakeEventSource.last!.onerror!();
    await vi.waitFor(() => expect(done).toEqual([{ ok: false, reason: "no-consent" }]));
  });

  it("names a dropped stream connection when the terms are on file", async () => {
    fetchMock.mockResolvedValue(status(true));
    const done: unknown[] = [];
    buildAndroidSdkImage(34, { onDone: (d) => done.push(d) });
    FakeEventSource.last!.onerror!();
    await vi.waitFor(() => expect(done).toEqual([{ ok: false, reason: "connection" }]));
  });

  it("reports nothing after the caller stopped the build", async () => {
    fetchMock.mockResolvedValue(status(true));
    const done: unknown[] = [];
    const stop = buildAndroidSdkImage(34, { onDone: (d) => done.push(d) });
    FakeEventSource.last!.onerror!();
    stop();
    await Promise.resolve();
    await Promise.resolve();
    expect(done).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// Re-scan seeding
// ---------------------------------------------------------------------------
describe("componentRows", () => {
  it("is the rows the list can show, and the software count where the server sent none", () => {
    expect(componentRows({ components: 15, componentRows: 96 })).toBe(96);
    expect(componentRows({ components: 15 })).toBe(15);
    expect(componentRows(undefined)).toBe(0);
  });
});

describe("formSourceOf", () => {
  it("leaves every source the picker offers alone", () => {
    for (const s of SOURCE_TYPES) expect(formSourceOf(s)).toBe(s);
  });

  // Not an input anyone picks: it is what a picked folder turned out to be. A
  // re-scan replays the folder, so the form shows the directory input again and
  // the scanner decides afresh whether it is still a Yocto build directory.
  it("replays a Yocto build directory as the folder it came from", () => {
    expect(formSourceOf("yocto-build-dir")).toBe("rootfs-dir");
  });

  it("keeps the deep scan-target variant, which the server handles", () => {
    expect(formSourceOf("scan-target-src")).toBe("scan-target-src");
  });
});

describe("getDiagnostics", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("requests the scan's summary by id and returns its text", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ text: "BomLens diagnostics\n" }),
    });
    vi.stubGlobal("fetch", fetchMock);
    expect(await getDiagnostics("run_1.0")).toBe("BomLens diagnostics\n");
    expect(fetchMock).toHaveBeenCalledWith("/diagnostics?id=run_1.0");
  });

  it("sends the on-screen error only when there is no id", async () => {
    const fetchMock = vi.fn().mockResolvedValue({ ok: true, json: async () => ({ text: "t" }) });
    vi.stubGlobal("fetch", fetchMock);
    await getDiagnostics(null, "Failed to launch scan: boom");
    expect(fetchMock).toHaveBeenCalledWith(
      "/diagnostics?error=Failed+to+launch+scan%3A+boom",
    );
    await getDiagnostics("run_1", "ignored");
    expect(fetchMock).toHaveBeenLastCalledWith("/diagnostics?id=run_1");
    await getDiagnostics(null, "x".repeat(900));
    expect(String(fetchMock.mock.calls.at(-1)?.[0]).length).toBeLessThan(560);
  });

  it("asks for the environment section alone when there is no id", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ text: "env" }),
    });
    vi.stubGlobal("fetch", fetchMock);
    await getDiagnostics(null);
    expect(fetchMock).toHaveBeenCalledWith("/diagnostics");
  });

  it("is null on an HTTP error, a network failure or a malformed body", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: false }));
    expect(await getDiagnostics("x")).toBeNull();
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("down")));
    expect(await getDiagnostics("x")).toBeNull();
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({ ok: true, json: async () => ({ text: 5 }) }),
    );
    expect(await getDiagnostics("x")).toBeNull();
  });
});

describe("getProjectInfo / scanExists", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("asks the server about a folder by source and target, and normalizes the answer", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ version: "2.4.1", versionFrom: "pom.xml", hasManifest: true, subProjects: ["a", 3], buildTools: { maven: true, gradle: "yes" } }),
    });
    vi.stubGlobal("fetch", fetchMock);
    expect(await getProjectInfo("rootfs-dir", "/scan-targets/x/app")).toEqual({
      version: "2.4.1",
      versionFrom: "pom.xml",
      hasManifest: true,
      subProjects: ["a"],
      buildTools: { maven: true, gradle: false },
      otherScanRunning: false,
    });
    expect(fetchMock.mock.calls[0][0]).toBe("/project-info?source=rootfs-dir&target=%2Fscan-targets%2Fx%2Fapp");
  });

  it("carries the engine memory warning and the running-scan flag, and drops a bad value", async () => {
    const answer = (extra: object) =>
      vi.fn().mockResolvedValue({
        ok: true,
        json: async () => ({ version: "", versionFrom: "", hasManifest: true, subProjects: [], buildTools: { maven: true, gradle: false }, ...extra }),
      });
    vi.stubGlobal("fetch", answer({ engineMemoryLowGb: 3, otherScanRunning: true }));
    expect(await getProjectInfo("current-dir", "")).toMatchObject({ engineMemoryLowGb: 3, otherScanRunning: true });
    vi.stubGlobal("fetch", answer({ engineMemoryLowGb: "3", otherScanRunning: "yes" }));
    const bad = await getProjectInfo("current-dir", "");
    expect(bad).not.toHaveProperty("engineMemoryLowGb");
    expect(bad?.otherScanRunning).toBe(false);
  });

  it("is null when the folder cannot be read or the server is unreachable", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: false }));
    expect(await getProjectInfo("current-dir", "")).toBeNull();
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("down")));
    expect(await getProjectInfo("current-dir", "")).toBeNull();
  });

  it("scanExists is true only on an explicit yes, and false when it cannot tell", async () => {
    const fetchMock = vi.fn().mockResolvedValue({ ok: true, json: async () => ({ exists: true }) });
    vi.stubGlobal("fetch", fetchMock);
    expect(await scanExists("my app", "1.0")).toBe(true);
    expect(fetchMock.mock.calls[0][0]).toBe("/scan-exists?project=my+app&version=1.0");
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: true, json: async () => ({}) }));
    expect(await scanExists("a", "1")).toBe(false);
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("down")));
    expect(await scanExists("a", "1")).toBe(false);
  });

  it("startScan sends timestamp only when the earlier scan is to be kept", () => {
    const urls: string[] = [];
    class FakeES {
      constructor(url: string) {
        urls.push(url);
      }
      addEventListener() {}
      close() {}
    }
    vi.stubGlobal("EventSource", FakeES);
    const base = { project: "p", version: "1", source: "current-dir", notice: true, security: true, deepLicense: false, identifyVendored: false, byteStable: false, deepCve: false } as ScanParams;
    const h = { onLog() {}, onDone() {}, onError() {} } as ScanHandlers;
    startScan(base, h);
    startScan({ ...base, timestamp: true }, h);
    expect(new URLSearchParams(urls[0].split("?")[1]).get("timestamp")).toBe("");
    expect(new URLSearchParams(urls[1].split("?")[1]).get("timestamp")).toBe("true");
    // The browser's time zone offset rides along, so a kept folder is named by
    // the clock the user sees and not by the container's UTC.
    expect(new URLSearchParams(urls[1].split("?")[1]).get("tz_offset")).toBe(String(new Date().getTimezoneOffset()));
  });
});
