// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

/**
 * The command the offline review page shows for making the reviewed SBOM: the scanner image runs
 * `snippet-review.py apply-bom` on the scan's results folder, mounted as /work. The output goes to
 * `--out`, written inside the image and only on success, so no shell redirect can empty an earlier file
 * and no shell has to write the file (PowerShell would write it as UTF-16).
 */
export type Shell = "posix" | "gitbash" | "powershell" | "cmd";

export const SHELLS: ReadonlyArray<{ id: Shell; label: string }> = [
  { id: "posix", label: "macOS, Linux" },
  { id: "gitbash", label: "Git Bash" },
  { id: "powershell", label: "PowerShell" },
  { id: "cmd", label: "Command Prompt" },
];

const TOOL = "/usr/local/lib/sbom/snippet-review.py";
// The results folder as each shell names it. Git Bash's $PWD is /c/..., which the Docker engine on
// Windows does not read, so cygpath -m gives the C:/... form.
const MOUNTS: Record<Shell, string> = {
  posix: '"$PWD":/work',
  gitbash: '"$(cygpath -m "$PWD")":/work',
  powershell: '"${PWD}:/work"',
  cmd: '"%cd%:/work"',
};
const IMAGE = "ghcr.io/sktelecom/bomlens";

/** One word for the shell: quoted so a space or a quote in a scan name stays part of the name. */
export function quoteFor(shell: Shell, word: string): string {
  if (shell === "cmd") return `"${word.replace(/"/g, "")}"`;
  if (shell === "powershell") return `'${word.replace(/'/g, "''")}'`;
  return `'${word.replace(/'/g, "'\\''")}'`;
}

export function applyCommand(shell: Shell, name: string, image: string = IMAGE): string {
  const q = (w: string) => quoteFor(shell, w);
  const mount = MOUNTS[shell];
  const run = [
    "docker run --rm",
    `-v ${mount}`,
    "-w /work",
    "--entrypoint python3",
    image,
    TOOL,
    "apply-bom",
    q(`${name}_bom.json`),
    q(`${name}_vendored_raw.json`),
    "snippet-decisions.json",
    "--out",
    q(`${name}_bom.reviewed.json`),
  ].join(" ");
  // Git Bash turns /work and the tool's path into Windows paths unless told not to.
  return shell === "gitbash" ? `MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' ${run}` : run;
}
