// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import react from "@vitejs/plugin-react";
import path from "node:path";
import { defineConfig, type Plugin } from "vite";
// @ts-expect-error -- plain .mjs plugin, no type declarations to import
import { thirdPartyNotices } from "./scripts/vite-third-party-notices.mjs";
import { OFFLINE_NAMESPACES } from "./src/offline/namespaces";

/** The page carries both languages, so of each locale file it keeps the groups the review screen reads. */
function reviewLocales(): Plugin {
  return {
    name: "review-locales",
    enforce: "pre",
    transform(code, id) {
      if (!/[\\/]locales[\\/](en|ko)[\\/]common\.json$/.test(id)) return null;
      const all = JSON.parse(code) as Record<string, unknown>;
      const kept = Object.fromEntries(OFFLINE_NAMESPACES.map((g) => [g, all[g]]));
      return { code: JSON.stringify(kept), map: null };
    },
  };
}

// The offline review page's bundle: the review screen of the app, built as one
// script and one stylesheet with fixed names (dist-offline/review.js, review.css,
// third-party-licenses.txt). `docker/lib/snippet-review.py page` writes them into
// a single HTML file together with the scan's data, so the page makes no request.
// Grammars for the code comparison are part of the script (one file, no chunks).
export default defineConfig({
  plugins: [reviewLocales(), react(), thirdPartyNotices()],
  resolve: {
    alias: [
      { find: /^@spdx3-map$/, replacement: path.resolve(__dirname, "./src/lib/spdx3-map-stub.json") },
      { find: "@", replacement: path.resolve(__dirname, "./src") },
    ],
  },
  publicDir: false,
  define: { "process.env.NODE_ENV": JSON.stringify("production") },
  build: {
    outDir: "dist-offline",
    emptyOutDir: true,
    // Fonts and images the stylesheets name would be separate files: inline them.
    assetsInlineLimit: Number.MAX_SAFE_INTEGER,
    cssCodeSplit: false,
    lib: {
      entry: path.resolve(__dirname, "./src/offline/main.tsx"),
      formats: ["iife"],
      name: "BomLensReview",
      fileName: () => "review.js",
      cssFileName: "review",
    },
  },
});
