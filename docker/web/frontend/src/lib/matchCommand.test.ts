// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import { applyCommand, quoteFor, SHELLS } from "./matchCommand";

describe("applyCommand", () => {
  it("writes the reviewed SBOM with --out, never through a redirect", () => {
    for (const { id } of SHELLS) {
      const cmd = applyCommand(id, "Demo_1.0");
      expect(cmd).not.toContain(">");
      expect(cmd).toContain("--out");
      expect(cmd).toContain("snippet-decisions.json");
    }
  });

  it("mounts the folder the way each shell spells it", () => {
    expect(applyCommand("posix", "A")).toContain('-v "$PWD":/work');
    expect(applyCommand("powershell", "A")).toContain('-v "${PWD}:/work"');
    expect(applyCommand("cmd", "A")).toContain('-v "%cd%:/work"');
    expect(applyCommand("gitbash", "A").startsWith("MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' docker run")).toBe(true);
    // The host side in drive form, as the Docker engine on Windows reads it.
    expect(applyCommand("gitbash", "A")).toContain('-v "$(cygpath -m "$PWD")":/work');
    expect(applyCommand("posix", "A").startsWith("docker run")).toBe(true);
  });

  it("names the image, tagged when the page knows the release", () => {
    expect(applyCommand("posix", "A")).toContain(" ghcr.io/sktelecom/bomlens /usr/local");
    expect(applyCommand("posix", "A", "ghcr.io/sktelecom/bomlens:1.15.11")).toContain(" ghcr.io/sktelecom/bomlens:1.15.11 /usr/local");
  });

  it("quotes the scan name for the shell", () => {
    expect(quoteFor("posix", "it's a b")).toBe("'it'\\''s a b'");
    expect(quoteFor("powershell", "it's")).toBe("'it''s'");
    expect(quoteFor("cmd", 'a "b"')).toBe('"a b"');
    expect(applyCommand("posix", "My Scan")).toContain("'My Scan_bom.json' 'My Scan_vendored_raw.json'");
    expect(applyCommand("posix", "My Scan")).toContain("--out 'My Scan_bom.reviewed.json'");
  });
});
