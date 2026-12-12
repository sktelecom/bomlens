// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

// The offline review page: the app's review screen, with the queue and the file
// texts carried in the page and the decisions kept in the browser. Built to one
// script and one stylesheet (`npm run build:offline`) that `snippet-review.py
// page` writes into a single HTML file. No fonts are bundled: they would be
// separate requests, and the page loads nothing.
import React from "react";
import ReactDOM from "react-dom/client";

import "@primer/primitives/dist/css/base/size/size.css";
import "@primer/primitives/dist/css/base/typography/typography.css";
import "@primer/primitives/dist/css/base/motion/motion.css";
import "@primer/primitives/dist/css/functional/size/border.css";
import "@primer/primitives/dist/css/functional/size/radius.css";
import "@primer/primitives/dist/css/functional/size/size.css";
import "@primer/primitives/dist/css/functional/typography/typography.css";
import "@primer/primitives/dist/css/functional/themes/light.css";
import "@primer/primitives/dist/css/functional/themes/dark.css";
import "../primer.css";
import "../index.css";

import { PrimerRoot } from "@/components/primer/PrimerRoot";
import i18n from "@/lib/i18n";
import { applyTheme, initialTheme } from "@/lib/theme";

import { type OfflineData, OfflineApp } from "./OfflineApp";

const holder = document.getElementById("bl-review-data");
const data = JSON.parse(holder?.textContent ?? "null") as OfflineData | null;
if (!data) throw new Error("the review data is missing from this page");

// The page follows the system's colours, as the page it replaces did.
applyTheme(document.documentElement, initialTheme(null, window.matchMedia("(prefers-color-scheme: dark)").matches));
void i18n.changeLanguage(data.lang === "ko" ? "ko" : "en").then(() => {
  ReactDOM.createRoot(document.getElementById("root")!).render(
    <React.StrictMode>
      <PrimerRoot>
        <OfflineApp data={data} />
      </PrimerRoot>
    </React.StrictMode>,
  );
});
