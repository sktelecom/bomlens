@echo off
REM Copyright 2026 SK Telecom Co., Ltd.
REM SPDX-License-Identifier: Apache-2.0
REM
REM scan-sbom.bat - former name of bomlens.bat, kept so existing shortcuts and commands
REM keep working. The last line transfers to the new script without "call",
REM so the arguments are not expanded a second time.
echo [NOTICE] scan-sbom.bat is now bomlens.bat. The old name still works. 1>&2
"%~dp0bomlens.bat" %*
