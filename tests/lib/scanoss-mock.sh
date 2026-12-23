#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# scanoss-mock.sh - a stand-in SCANOSS client for tests that run identify-vendored.sh without the image.
#
# Sourced by a test script. identify-vendored.sh runs scanoss_client.py with the image's Python;
# scanoss_mock_lib makes a copy of the library that runs it with another one. scanoss_mock_env gives an
# environment whose scanoss.cli runs the scanoss-mock found on PATH with the client's arguments and the
# environment scanoss.cli was imported with, and whose requests stand-ins let scanoss_client.py install
# its redirect rule.

# scanoss_mock_lib <lib> <dir> <python>: copy the library <lib> to <dir> with identify-vendored.sh running
# the client with <python>, and print the copy's identify-vendored.sh.
scanoss_mock_lib() {
    mkdir -p "$2" && cp -R "$1/." "$2/" || return 1
    sed "s#^SCANOSS_PYTHON=/usr/local/bin/python3\$#SCANOSS_PYTHON='$3'#" "$1/identify-vendored.sh" > "$2/identify-vendored.sh" || return 1
    grep -qxF "SCANOSS_PYTHON='$3'" "$2/identify-vendored.sh" \
        || { echo "scanoss_mock_lib: no SCANOSS_PYTHON=/usr/local/bin/python3 line in $1/identify-vendored.sh" >&2; return 1; }
    echo "$2/identify-vendored.sh"
}

# scanoss_mock_env <dir>: create the environment in <dir> without pip and print its site-packages folder.
scanoss_mock_env() {
    local site
    python3 -m venv --without-pip "$1" || return 1
    site="$("$1/bin/python" -I -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')" || return 1
    scanoss_mock_requests "$site"
    mkdir -p "$site/scanoss"
    : > "$site/scanoss/__init__.py"
    printf '%s\n' 'import os, shutil, subprocess, sys' 'ENV = dict(os.environ)' 'def main():' \
        '    return subprocess.call([shutil.which("scanoss-mock")] + sys.argv[1:], env=ENV)' > "$site/scanoss/cli.py"
    echo "$site"
}

# scanoss_mock_requests <site-packages>: requests stand-ins that strip Authorization only when the host changes.
scanoss_mock_requests() {
    mkdir -p "$1/requests"
    : > "$1/requests/__init__.py"
    cat > "$1/requests/sessions.py" <<'PY'
import urllib.parse
class Session:
    def send(self, request, **kwargs):
        return request
    def rebuild_auth(self, prepared_request, response):
        pass
    def should_strip_auth(self, old_url, new_url):
        return urllib.parse.urlsplit(old_url).netloc != urllib.parse.urlsplit(new_url).netloc
PY
}

# scanoss_mock_bin <dir>: make <dir>/scanoss-mock executable and put beside it the scanoss-py that
# identify-vendored.sh looks for on PATH. That scanoss-py is never run.
scanoss_mock_bin() {
    printf '%s\n' '#!/bin/sh' 'exit 1' > "$1/scanoss-py"
    chmod +x "$1/scanoss-py" "$1/scanoss-mock"
}
