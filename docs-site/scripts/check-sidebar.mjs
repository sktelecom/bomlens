// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Checks the hand-written parts of the sidebar in astro.config.mjs: every English page
// in docs/guides and docs/concepts is listed exactly once, and no listed slug lacks a page.
// Usage: node scripts/check-sidebar.mjs   (run from docs-site/)
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const config = fs.readFileSync(path.join(root, 'docs-site', 'astro.config.mjs'), 'utf8');
const sidebar = config.slice(config.indexOf('sidebar: ['));
const listed = [...sidebar.matchAll(/'((?:guides|concepts)\/[a-z0-9-]+)'/g)].map((m) => m[1]);

let bad = 0;
for (const dir of ['guides', 'concepts']) {
  const pages = fs.readdirSync(path.join(root, 'docs', dir))
    .filter((f) => f.endsWith('.md') && !f.endsWith('.ko.md'))
    .map((f) => `${dir}/${f.slice(0, -3)}`);
  for (const p of pages) {
    const n = listed.filter((x) => x === p).length;
    if (n !== 1) { console.error(`sidebar: ${p} is listed ${n} times (expected 1)`); bad++; }
  }
  for (const s of listed.filter((x) => x.startsWith(`${dir}/`))) {
    if (!pages.includes(s)) { console.error(`sidebar: ${s} has no page`); bad++; }
  }
}
if (bad) process.exit(1);
console.log(`sidebar: ${listed.length} guide and concept pages, each listed once`);
