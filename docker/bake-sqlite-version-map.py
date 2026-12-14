#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# bake-sqlite-version-map.py - store cve-bin-tool's sqlite version map in the
# firmware image, at build time.
#
# Usage: HOME=<cve-bin-tool home> bake-sqlite-version-map.py
#
# cve-bin-tool's sqlite checker maps SQLITE_SOURCE_ID strings to releases with a
# table it reads from https://www.sqlite.org/changes.html when the checker is
# loaded, kept in ~/.cache/cve-bin-tool/version_map.db and refreshed every 30
# days. Without network that read fails and cve-bin-tool stops before scanning.
# Importing the checker here fills the table with cve-bin-tool's own code; the
# refresh date is then set to 2100-01-01 so a scan never fetches it again. The
# map is therefore as of the image build: a SQLite release made later has no
# entry, and a binary of it can get the SQLITE_SOURCE_ID date and hash as its
# version instead of a release number.
# The build fails when the page cannot be read or yields too few rows.

import os
import sqlite3
import sys

CHANGES_URL = "https://www.sqlite.org/changes.html"
MIN_ROWS = 100
NO_REFRESH_UNTIL = 4102444800  # 2100-01-01T00:00:00Z

try:
    from cve_bin_tool.checkers.sqlite import SqliteChecker
except Exception as exc:  # the checker raises when the download returned nothing
    sys.exit(f"[build] ERROR: could not fetch {CHANGES_URL} for cve-bin-tool's "
             f"sqlite version map ({type(exc).__name__}: {exc})")

rows = len(SqliteChecker.VERSION_MAP)
if rows < MIN_ROWS:
    sys.exit(f"[build] ERROR: the sqlite version map has {rows} rows (expected at "
             f"least {MIN_ROWS}); {CHANGES_URL} was not read as expected")

db = os.path.expanduser("~/.cache/cve-bin-tool/version_map.db")
con = sqlite3.connect(db)
con.execute("UPDATE latest_update_sqlite SET datestamp = ?", (NO_REFRESH_UNTIL,))
con.commit()
con.close()
print(f"[build] sqlite version map: {rows} rows, refresh held until 2100-01-01")
