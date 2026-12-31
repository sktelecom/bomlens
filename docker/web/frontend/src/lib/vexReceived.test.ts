// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import type { VexReceivedStatement, VulnItem } from "./api";
import { normPurl, receivedFor, receivedIndex } from "./vexReceived";

const row = (over: Partial<VulnItem>): VulnItem =>
  ({ id: "CVE-1", severity: "HIGH", pkg: "openssl", installed: "3.0.0", ...over }) as VulnItem;

const stmt = (over: Partial<VexReceivedStatement>): VexReceivedStatement => ({
  cve: "CVE-1",
  state: "not_affected",
  ...over,
});

describe("receivedFor", () => {
  it("normalizes a purl the way the server does", () => {
    expect(normPurl("pkg:npm/Foo@1.0?arch=x#sub")).toBe("pkg:npm/foo@1.0");
    expect(normPurl("pkg:golang/github.com/BurntSushi/toml@v1.3.2-RC1")).toBe("pkg:golang/github.com/burntsushi/toml@v1.3.2-rc1");
    expect(normPurl("pkg:rpm/Fedora/Foo@1")).toBe("pkg:rpm/fedora/Foo@1");
    expect(normPurl("pkg:generic/Tool@1")).toBe("pkg:generic/Tool@1");
    expect(normPurl("pkg:maven/Org.Acme/Core@1")).toBe("pkg:maven/Org.Acme/Core@1");
    expect(normPurl("pkg:PyPI/Foo_Bar.baz@1")).toBe("pkg:pypi/foo-bar-baz@1");
    expect(normPurl("pkg:nuget/Newtonsoft.Json@13.0.1")).toBe("pkg:nuget/newtonsoft.json@13.0.1");
  });

  it("joins a Trivy-style lower-case Go purl to a statement written with the module's case", () => {
    const idx = receivedIndex([stmt({ purl: "pkg:golang/github.com/BurntSushi/toml@v1.3.2" })], "acme 1");
    expect(receivedFor(idx, row({ purl: "pkg:golang/github.com/burntsushi/toml@v1.3.2", pkg: "toml", installed: "v1.3.2" }))?.state).toBe(
      "not_affected",
    );
  });

  it("matches a row with a purl on the purl, ignoring qualifiers and case", () => {
    const idx = receivedIndex([stmt({ purl: "pkg:npm/foo@1.0", pkg: "foo", installed: "1.0" })], "acme 1");
    expect(receivedFor(idx, row({ purl: "pkg:NPM/foo@1.0?x=1", pkg: "foo", installed: "1.0" }))?.state).toBe(
      "not_affected",
    );
  });

  it("never applies a purl-bearing statement to another purl that shares a name", () => {
    const idx = receivedIndex([stmt({ purl: "pkg:npm/openssl@3.0.0", pkg: "openssl", installed: "3.0.0" })], null);
    expect(receivedFor(idx, row({ purl: "pkg:generic/openssl@3.0.0" }))).toBeUndefined();
  });

  it("lets a row with no purl match by name and version, whatever the statement carries", () => {
    const idx = receivedIndex([stmt({ purl: "pkg:generic/openssl@3.0.0", pkg: "openssl", installed: "3.0.0" })], null);
    expect(receivedFor(idx, row({}))?.state).toBe("not_affected");
    expect(receivedFor(idx, row({ installed: "3.0.1" }))).toBeUndefined();
  });

  it("lets a purl-less statement reach a row that has a purl, by name and version", () => {
    const idx = receivedIndex([stmt({ pkg: "openssl", installed: "3.0.0" })], null);
    expect(receivedFor(idx, row({ purl: "pkg:generic/openssl@3.0.0" }))?.state).toBe("not_affected");
  });

  it("applies a product-level statement only where no component statement did", () => {
    const idx = receivedIndex(
      [
        stmt({ scope: "product", state: "fixed", detail: "not shipped" }),
        stmt({ pkg: "openssl", installed: "3.0.0", state: "affected" }),
      ],
      "acme 1",
    );
    expect(receivedFor(idx, row({}))?.state).toBe("affected");
    const other = receivedFor(idx, row({ pkg: "zlib", installed: "1" }));
    expect(other).toMatchObject({ state: "fixed", detail: "not shipped", source: "acme 1" });
    expect(receivedFor(idx, row({ id: "CVE-2" }))).toBeUndefined();
  });
});
