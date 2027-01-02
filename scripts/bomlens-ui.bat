@echo off
REM Copyright 2026 SK Telecom Co., Ltd.
REM SPDX-License-Identifier: Apache-2.0
REM Licensed under the Apache License, Version 2.0.
REM
REM bomlens-ui.bat - launch the BomLens local web UI on Windows.
REM Double-click this file to start the browser-based interface.
REM
REM Encoding contract: UTF-8 WITHOUT BOM, CRLF line endings. A BOM breaks the
REM first line (@echo off) and LF-only endings break goto label seeking.
REM Message strings must contain no "%" and no "!" (see :say below).

chcp 65001 >nul
setlocal

REM --- settings file -------------------------------------------------------
REM Environment variables do not survive a double-click, so the same knobs are
REM readable from a plain text file next to this script. Precedence is
REM real environment variable > settings file > built-in default.
call :cfg_load

REM --- defaults ------------------------------------------------------------
if not defined SBOM_SCANNER_IMAGE set "SBOM_SCANNER_IMAGE=ghcr.io/sktelecom/bomlens:latest"
set "DOCKER_IMAGE=%SBOM_SCANNER_IMAGE%"
if not defined UI_PORT set "UI_PORT=8080"
REM The web UI reaches the engine socket to run scans, so it is published to the
REM loopback interface only. Set UI_BIND_ADDRESS=0.0.0.0 to reach it from another
REM machine, and put it behind something that authenticates.
if not defined UI_BIND_ADDRESS set "UI_BIND_ADDRESS=127.0.0.1"
REM missing = pull only when absent (default), always = refresh, never = offline
if not defined SBOM_PULL set "SBOM_PULL=missing"

REM Results land in a dedicated folder under the user's home directory, which
REM both Rancher Desktop and Docker Desktop share by default. Double-clicking
REM this .bat would otherwise dump artifacts next to the script. Each scan goes
REM into a <project>_<version>/ subfolder under here (created by server.py).
REM Override the base with SBOM_OUTPUT_DIR.
set "OUTDIR=%SBOM_OUTPUT_DIR%"
if not defined OUTDIR set "OUTDIR=%USERPROFILE%\sbom-output"
REM Strip a trailing backslash before OUTDIR is used in -v "%OUTDIR%":/src (twice
REM below): "D:\out\" would emit "D:\out\":/src and the backslash escapes the
REM closing quote, mangling the mount — the same fix applied to SBOM_UI_MOUNT_DIR.
if "%OUTDIR:~-1%"=="\" set "OUTDIR=%OUTDIR:~0,-1%"
if not exist "%OUTDIR%" mkdir "%OUTDIR%"

call :detect_lang
call :load_msgs

REM --- optional extra scan folder ------------------------------------------
REM Point SBOM_UI_MOUNT_DIR at a folder and it shows up in the web UI as a
REM read-only scan target (e.g. an extracted Linux rootfs). Same idea as
REM bomlens.sh --ui --mount, reachable by double-click.
set "MOUNT_V="
set "SCAN_ROOTS="
if not defined SBOM_UI_MOUNT_DIR goto :mount_done
REM Strip a trailing backslash: "D:\rootfs\" would emit "D:\rootfs\":/... and the
REM backslash escapes the closing quote, mangling the whole mount spec.
if "%SBOM_UI_MOUNT_DIR:~-1%"=="\" set "SBOM_UI_MOUNT_DIR=%SBOM_UI_MOUNT_DIR:~0,-1%"
if not exist "%SBOM_UI_MOUNT_DIR%\" goto :err_mount_missing
REM Reject shell metacharacters rather than trying to quote around them: this
REM value is expanded into a command line, and making that bullet-proof in cmd
REM is a losing battle. A clear sentence beats a cryptic Docker error.
call :check_mount_chars
if defined BAD_CHAR goto :err_mount_badchar
set "MOUNT_V=-v "%SBOM_UI_MOUNT_DIR%":/scan-targets/mounted:ro"
set "SCAN_ROOTS=/scan-targets/mounted|%SBOM_UI_MOUNT_DIR%"
:mount_done

REM --- extra CA bundle (a proxy that inspects TLS) -------------------------
REM Point SBOM_EXTRA_CA_CERTS at the proxy's CA bundle (PEM) and the UI
REM container trusts it, as do the scan containers it starts (they see the
REM same file through --volumes-from). Same as bomlens.sh --ui.
REM A relative path is made absolute first: Docker would read a bare name as
REM a named volume. --mount, not -v: a file the engine cannot see stops
REM docker run instead of turning into an empty folder in the container.
REM The guard-state folder the CLI and the desktop app use (%LOCALAPPDATA%\bomlens\scan-guard),
REM so a folder scan here takes turns with another scan of the same folder and
REM can put back a source tree an earlier, killed scan left changed.
set "GUARD_V="
set "GUARD_DIR=%LOCALAPPDATA%\bomlens\scan-guard"
if not defined LOCALAPPDATA set "GUARD_DIR=%USERPROFILE%\AppData\Local\bomlens\scan-guard"
if not exist "%GUARD_DIR%\" mkdir "%GUARD_DIR%" >nul 2>&1
if exist "%GUARD_DIR%\" if not exist "%GUARD_DIR%\run-records\" mkdir "%GUARD_DIR%\run-records" >nul 2>&1
if exist "%GUARD_DIR%\" set "GUARD_V=-v "%GUARD_DIR%":/bomlens-state"
set "CA_V="
REM Build files for the Android SDK image, when this bundle carries them (read-only).
set "ANDROID_V="
for %%I in ("%~dp0..\docker\android") do if exist "%%~fI\Dockerfile" set "ANDROID_V=-v "%%~fI":/opt/bomlens-android-build:ro -e BOMLENS_ANDROID_BUILD_DIR=/opt/bomlens-android-build"
if not defined SBOM_EXTRA_CA_CERTS goto :ca_done
call :check_ca_chars
if defined BAD_CHAR goto :err_ca_badchar
for %%F in ("%SBOM_EXTRA_CA_CERTS%") do set "SBOM_EXTRA_CA_CERTS=%%~fF"
if exist "%SBOM_EXTRA_CA_CERTS%\" goto :err_ca_missing
if not exist "%SBOM_EXTRA_CA_CERTS%" goto :err_ca_missing
findstr /C:"-----BEGIN CERTIFICATE-----" "%SBOM_EXTRA_CA_CERTS%" >nul 2>&1
if errorlevel 1 goto :err_ca_not_pem
set "CA_V=--mount "type=bind,source=%SBOM_EXTRA_CA_CERTS%,target=/bomlens-ca/extra.pem,readonly" -e BOMLENS_EXTRA_CA_CERTS=/bomlens-ca/extra.pem"
:ca_done

REM --- proxy ---------------------------------------------------------------
REM HTTP_PROXY, HTTPS_PROXY and NO_PROXY reach the UI container by name, and
REM server.py hands them on to the scans it starts. Same as bomlens.sh --ui.
REM Each is passed in both cases (cmd names are case-insensitive, the tools in
REM the container are not). A proxy on this machine's loopback address is left
REM out: inside the container that address is the container itself.
set "PROXY_E="
set "PV=%HTTP_PROXY%"
call :proxy_loopback
if defined HTTP_PROXY if not defined PV_LOOP set "PROXY_E=-e HTTP_PROXY -e http_proxy"
set "PV=%HTTPS_PROXY%"
call :proxy_loopback
if defined HTTPS_PROXY if not defined PV_LOOP set "PROXY_E=%PROXY_E% -e HTTPS_PROXY -e https_proxy"
if defined NO_PROXY set "PROXY_E=%PROXY_E% -e NO_PROXY -e no_proxy"
set "PV="

REM --- Docker checks (the real prerequisite) -------------------------------
REM `docker version` also talks to the daemon, so it fails when the engine is
REM merely stopped. Distinguish the two with `where`, otherwise a user whose
REM engine is off is told to go install Docker they already have.
docker version >nul 2>&1
if not errorlevel 1 goto :docker_ok
where docker >nul 2>&1
if errorlevel 1 goto :err_no_docker
goto :err_no_engine
:docker_ok
docker info >nul 2>&1
if errorlevel 1 goto :err_no_engine

REM --- scanner image: local -> offline tar -> registry ----------------------
if /i "%SBOM_PULL%"=="always" goto :do_pull
docker image inspect "%DOCKER_IMAGE%" >nul 2>&1
if not errorlevel 1 goto :image_ready
if not defined SBOM_IMAGE_TAR if exist "%~dp0bomlens-image.tar" set "SBOM_IMAGE_TAR=%~dp0bomlens-image.tar"
if defined SBOM_IMAGE_TAR goto :do_load
if /i "%SBOM_PULL%"=="never" goto :err_no_image
goto :do_pull

:do_load
call :say M_LOAD_TAR
call :sayval SBOM_IMAGE_TAR
docker load -i "%SBOM_IMAGE_TAR%"
if errorlevel 1 goto :err_load_failed
goto :image_ready

:do_pull
call :say M_SEP
call :say M_PULL_1
call :say M_PULL_2
call :say M_PULL_3
call :sayval DOCKER_IMAGE
call :say M_SEP
docker pull "%DOCKER_IMAGE%"
if errorlevel 1 goto :err_pull_failed
:image_ready

REM --- pick a free port ----------------------------------------------------
REM A busy or reserved port used to fail inside docker run, after the browser
REM had already been opened, and the window then closed with no message.
call :cache_ranges
set "PORT_START=%UI_PORT%"
set /a PORT_TRIES=0
:port_scan
set "PORT_BUSY="
call :check_port %UI_PORT%
if not defined PORT_BUSY goto :port_ok
set /a PORT_TRIES+=1
if %PORT_TRIES% GEQ 20 goto :err_no_port
set /a UI_PORT+=1
goto :port_scan
:port_ok
if not "%UI_PORT%"=="%PORT_START%" call :say M_PORT_MOVED
if not "%UI_PORT%"=="%PORT_START%" echo   %PORT_START% -^> %UI_PORT%

call :say M_SEP
call :say M_TITLE
call :say M_URL
echo   http://localhost:%UI_PORT%
call :say M_OUTDIR
call :sayval OUTDIR
call :say M_CLOSE_HINT
call :say M_SEP

REM Open the browser shortly after the server comes up. The port was verified
REM free above, so the bind below is very likely to succeed.
REM Wait until the server answers (the first start can take about a minute),
REM for up to 120 s. Without curl.exe, fall back to a fixed 4 s wait.
REM When the server answered, "ready" is written to READY_FILE: a container that
REM ends with a stop signal after that was stopped, not a failed start. Same as
REM bomlens.sh --ui. BOMLENS_UI_NO_BROWSER=1 leaves the browser closed (the
REM check still runs); OPEN_CMD is then a command that does nothing.
call :ready_file
set "OPEN_CMD=start http://localhost:%UI_PORT%"
if "%BOMLENS_UI_NO_BROWSER%"=="1" set "OPEN_CMD=ver >nul"
if /i "%BOMLENS_UI_NO_BROWSER%"=="true" set "OPEN_CMD=ver >nul"
if /i "%BOMLENS_UI_NO_BROWSER%"=="yes" set "OPEN_CMD=ver >nul"
where curl.exe >nul 2>&1
if errorlevel 1 goto :open_fixed
if defined READY_FILE goto :open_mark
start "" cmd /c "for /l %%i in (1,1,120) do @(curl.exe -fs -o nul --max-time 2 http://localhost:%UI_PORT% && (%OPEN_CMD% & exit) || timeout /t 1 >nul)"
goto :open_done
:open_mark
start "" cmd /c "for /l %%i in (1,1,120) do @(curl.exe -fs -o nul --max-time 2 http://localhost:%UI_PORT% && (echo ready>%READY_FILE%& %OPEN_CMD% & exit) || timeout /t 1 >nul)"
goto :open_done
:open_fixed
start "" cmd /c "timeout /t 4 >nul & %OPEN_CMD%"
:open_done

docker run --rm -it ^
    -p %UI_BIND_ADDRESS%:%UI_PORT%:8080 ^
    -v "%OUTDIR%":/src ^
    -v "%OUTDIR%":/host-output ^
    %MOUNT_V% ^
    %CA_V% ^
    %PROXY_E% ^
    %GUARD_V% ^
    %ANDROID_V% ^
    -v /var/run/docker.sock:/var/run/docker.sock ^
    -e MODE=UI ^
    -e UI_PORT=8080 ^
    -e SBOM_SCANNER_IMAGE="%DOCKER_IMAGE%" ^
    -e SBOM_UI_HOST_DIR="%OUTDIR%" ^
    -e SBOM_UI_SCAN_ROOTS="%SCAN_ROOTS%" ^
    -e CDXGEN_IMAGE_PREFIX ^
    -e CDXGEN_JAVA_IMAGE ^
    -e SBOM_PULL ^
    -e BOMLENS_OS_LICENSES ^
    -e BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES ^
    -e BOMLENS_FETCH_ORIGINALS ^
    -e SCANOSS_API_URL ^
    -e SCANOSS_API_KEY ^
    -e BOMLENS_MATCH_ENGINE ^
    -e BOMLENS_MATCH_ENGINE_IMAGE ^
    "%DOCKER_IMAGE%"
set "RC=%ERRORLEVEL%"

REM 130 is Ctrl+C, 143 is SIGTERM and 137 is the SIGKILL docker stop sends when
REM the server does not end on SIGTERM. After the UI answered, each of these is
REM a normal stop, so it is not reported as a failed start. Ctrl+C before that
REM ends the start, which is not a failure either.
set "STOP_OK="
if "%RC%"=="0" set "STOP_OK=1"
set "UI_WAS_READY="
if defined READY_FILE if exist "%READY_FILE%" set "UI_WAS_READY=1"
if defined UI_WAS_READY if "%RC%"=="130" set "STOP_OK=1"
if defined UI_WAS_READY if "%RC%"=="137" set "STOP_OK=1"
if defined UI_WAS_READY if "%RC%"=="143" set "STOP_OK=1"
if defined STOP_OK set "RC=0"
set "UI_END=failed"
if defined STOP_OK set "UI_END=stopped"
if not defined STOP_OK if "%RC%"=="130" set "UI_END=interrupted"

REM Always report and hold the window. Without this, a bind failure or a
REM container crash closed the console instantly and left no clue at all.
echo.
if "%UI_END%"=="failed" call :say M_RUN_FAILED
if "%UI_END%"=="interrupted" call :say M_START_INTERRUPTED
if not "%UI_END%"=="interrupted" call :say M_STOPPED
if "%UI_END%"=="failed" echo   exit code: %RC%
call :say M_PRESS
pause >nul
call :cleanup
endlocal & exit /b %RC%

REM ==========================================================================
REM Failure paths. Each one prints an explanation and holds the window open.
REM ==========================================================================
:err_no_docker
call :say M_ERR_NO_DOCKER
call :say M_OPT_HEAD
call :say M_OPT_RANCHER
call :say M_OPT_WSL
call :say M_OPT_DD
echo.
call :say M_HINT_CHECK
goto :die

:err_no_engine
call :say M_ERR_NO_ENGINE
goto :die

:err_mount_missing
call :say M_ERR_MOUNT_MISSING
call :sayval SBOM_UI_MOUNT_DIR
goto :die

:err_mount_badchar
call :say M_ERR_MOUNT_BADCHAR
call :sayval SBOM_UI_MOUNT_DIR
goto :die

:err_ca_missing
call :say M_ERR_CA_MISSING
call :sayval SBOM_EXTRA_CA_CERTS
goto :die

:err_ca_badchar
call :say M_ERR_CA_BADCHAR
call :sayval SBOM_EXTRA_CA_CERTS
goto :die

:err_ca_not_pem
call :say M_ERR_CA_NOT_PEM
call :sayval SBOM_EXTRA_CA_CERTS
goto :die

:err_no_image
call :say M_ERR_NO_IMAGE
call :sayval DOCKER_IMAGE
goto :die

:err_load_failed
call :say M_ERR_LOAD_FAILED
call :sayval SBOM_IMAGE_TAR
goto :die

:err_pull_failed
call :say M_ERR_PULL_1
call :say M_ERR_PULL_2
call :say M_ERR_PULL_3
call :say M_ERR_PULL_4
call :say M_ERR_PULL_5
goto :die

:err_no_port
call :say M_ERR_NO_PORT
echo   %PORT_START% - %UI_PORT%
goto :die

:die
echo.
call :say M_PRESS
pause >nul
call :cleanup
endlocal & exit /b 1

REM ==========================================================================
REM Helpers
REM ==========================================================================

REM Print a message by variable NAME. Delayed expansion is enabled only inside
REM this routine: `echo %VAR%` re-parses "&", "|" and ">" out of the message and
REM would run them as commands (a message containing "&" hangs the script), while
REM turning delayed expansion on globally would corrupt paths containing "!".
REM Cost of this trade: message strings must not contain "!".
REM Remove the reserved-range snapshot written by :cache_ranges and the ready
REM marker written by the browser helper.
:cleanup
if defined RANGE_FILE del "%RANGE_FILE%" >nul 2>&1
if defined READY_FILE del "%READY_FILE%" >nul 2>&1
goto :eof

REM Pick the ready marker path. It is written from inside a quoted cmd /c line,
REM where it cannot be quoted itself, so the short (8.3) form of TEMP is used and
REM a path that still has a space, a separator cmd splits on (, ; =), a percent
REM sign the inner cmd would expand, or another cmd metacharacter is not used at
REM all. The launcher then reports every non-zero exit code as before.
:ready_file
set "READY_FILE="
if not defined TEMP goto :eof
for %%T in ("%TEMP%") do set "READY_FILE=%%~sT\bomlens-ui-ready-%RANDOM%%RANDOM%.txt"
REM The part before the first percent sign, equals sign, comma, semicolon or
REM space is the whole path only when there is none of them.
set "RF_HEAD="
for /f "eol=| tokens=1 delims=%%=,; " %%a in ("%READY_FILE%") do set "RF_HEAD=%%a"
if not "%RF_HEAD%"=="%READY_FILE%" set "READY_FILE="
set "RF_HEAD="
if not defined READY_FILE goto :eof
if not "%READY_FILE: =%"=="%READY_FILE%" set "READY_FILE="
if not defined READY_FILE goto :eof
if not "%READY_FILE:(=%"=="%READY_FILE%" set "READY_FILE="
if not defined READY_FILE goto :eof
if not "%READY_FILE:)=%"=="%READY_FILE%" set "READY_FILE="
if not defined READY_FILE goto :eof
if not "%READY_FILE:&=%"=="%READY_FILE%" set "READY_FILE="
if not defined READY_FILE goto :eof
if not "%READY_FILE:^=%"=="%READY_FILE%" set "READY_FILE="
if not defined READY_FILE goto :eof
if not "%READY_FILE:!=%"=="%READY_FILE%" set "READY_FILE="
if not defined READY_FILE goto :eof
if exist "%READY_FILE%" del "%READY_FILE%" >nul 2>&1
goto :eof

:say
setlocal EnableDelayedExpansion
echo(!%~1!
endlocal & goto :eof

REM Print an indented VALUE (a path, an image ref) by variable NAME. Same reason
REM as :say — `echo   %SOMEPATH%` on a folder called "a&b" prints "a" and then
REM tries to run "b" as a command.
:sayval
setlocal EnableDelayedExpansion
echo   !%~1!
endlocal & goto :eof

REM Reject characters that break cmd command-line construction. Works on the
REM variable directly: passing the value as an argument and echoing it would
REM re-parse the very metacharacters we are trying to detect.
:check_mount_chars
set "BAD_CHAR="
if not "%SBOM_UI_MOUNT_DIR:!=%"=="%SBOM_UI_MOUNT_DIR%" set "BAD_CHAR=1"
if not "%SBOM_UI_MOUNT_DIR:&=%"=="%SBOM_UI_MOUNT_DIR%" set "BAD_CHAR=1"
if not "%SBOM_UI_MOUNT_DIR:|=%"=="%SBOM_UI_MOUNT_DIR%" set "BAD_CHAR=1"
if not "%SBOM_UI_MOUNT_DIR:<=%"=="%SBOM_UI_MOUNT_DIR%" set "BAD_CHAR=1"
if not "%SBOM_UI_MOUNT_DIR:>=%"=="%SBOM_UI_MOUNT_DIR%" set "BAD_CHAR=1"
if not "%SBOM_UI_MOUNT_DIR:^=%"=="%SBOM_UI_MOUNT_DIR%" set "BAD_CHAR=1"
goto :eof

REM The same check for the CA bundle path, plus the comma, which would split
REM the --mount value.
:check_ca_chars
set "BAD_CHAR="
if not "%SBOM_EXTRA_CA_CERTS:,=%"=="%SBOM_EXTRA_CA_CERTS%" set "BAD_CHAR=1"
if not "%SBOM_EXTRA_CA_CERTS:!=%"=="%SBOM_EXTRA_CA_CERTS%" set "BAD_CHAR=1"
if not "%SBOM_EXTRA_CA_CERTS:&=%"=="%SBOM_EXTRA_CA_CERTS%" set "BAD_CHAR=1"
if not "%SBOM_EXTRA_CA_CERTS:|=%"=="%SBOM_EXTRA_CA_CERTS%" set "BAD_CHAR=1"
if not "%SBOM_EXTRA_CA_CERTS:<=%"=="%SBOM_EXTRA_CA_CERTS%" set "BAD_CHAR=1"
if not "%SBOM_EXTRA_CA_CERTS:>=%"=="%SBOM_EXTRA_CA_CERTS%" set "BAD_CHAR=1"
if not "%SBOM_EXTRA_CA_CERTS:^=%"=="%SBOM_EXTRA_CA_CERTS%" set "BAD_CHAR=1"
goto :eof

REM Set PV_LOOP when the proxy URL in PV points at this machine (127.x,
REM localhost or [::1], with or without a scheme). Works on the variable
REM directly, like :check_mount_chars.
:proxy_loopback
set "PV_LOOP="
if not defined PV goto :eof
if "%PV:~0,4%"=="127." set "PV_LOOP=1"
if not "%PV:://127.=%"=="%PV%" set "PV_LOOP=1"
if /i "%PV%"=="localhost" set "PV_LOOP=1"
if /i "%PV:~0,10%"=="localhost:" set "PV_LOOP=1"
if /i "%PV:~0,10%"=="localhost/" set "PV_LOOP=1"
if /i "%PV:~-12%"=="://localhost" set "PV_LOOP=1"
if not "%PV:://localhost:=%"=="%PV%" set "PV_LOOP=1"
if not "%PV:://localhost/=%"=="%PV%" set "PV_LOOP=1"
if "%PV:~0,5%"=="[::1]" set "PV_LOOP=1"
if not "%PV:://[::1]=%"=="%PV%" set "PV_LOOP=1"
goto :eof

REM Snapshot the Hyper-V/WSL reserved ranges ONCE. Running netsh per candidate
REM port cost ~6 seconds on a machine with a handful of ranges, which would be
REM added to every single launch. A netsh blocked by group policy just leaves the
REM file empty: that means "no reserved ranges known", not a blocked launch.
:cache_ranges
set "RANGE_FILE=%TEMP%\bomlens-ranges-%RANDOM%%RANDOM%.txt"
netsh int ipv4 show excludedportrange protocol=tcp > "%RANGE_FILE%" 2>nul
goto :eof

REM Busy if something is LISTENING on it, OR if it falls inside a reserved range.
REM The reserved-range case is the common false green light on Windows 11:
REM nothing is listening, yet docker still cannot bind.
:check_port
netstat -an | findstr /R /C:":%~1 .*LISTENING" >nul 2>&1
if not errorlevel 1 set "PORT_BUSY=1"
if defined PORT_BUSY goto :eof
if not exist "%RANGE_FILE%" goto :eof
for /f "usebackq tokens=1,2" %%a in ("%RANGE_FILE%") do call :check_range "%%a" "%%b" %~1
goto :eof

REM netsh output is localized (Japanese headers on a Japanese laptop), so a row
REM counts only when BOTH tokens are numeric — never match on header text.
REM The numeric test uses `set /a` rather than findstr so that no process is
REM spawned per row; with several ranges that was the whole cost of the check.
:check_range
set "A=%~1"
set "B=%~2"
set /a "NA=A" 2>nul
set /a "NB=B" 2>nul
if not "%NA%"=="%A%" goto :eof
if not "%NB%"=="%B%" goto :eof
if %~3 LSS %A% goto :eof
if %~3 GTR %B% goto :eof
set "PORT_BUSY=1"
goto :eof

REM --- settings file -------------------------------------------------------
:cfg_load
set "CFG_FILE=%~dp0bomlens.settings.txt"
if not exist "%CFG_FILE%" set "CFG_FILE=%USERPROFILE%\.bomlens\settings.txt"
if not exist "%CFG_FILE%" goto :eof
for /f "usebackq eol=# tokens=1,* delims==" %%a in ("%CFG_FILE%") do call :cfg_set "%%a" "%%b"
goto :eof

:cfg_set
set "K=%~1"
set "V=%~2"
if not defined K goto :eof
REM Whitelist: never `set` an arbitrary name out of a text file.
set "OK="
for %%w in (SBOM_LANG UI_PORT UI_BIND_ADDRESS SBOM_SCANNER_IMAGE SBOM_OUTPUT_DIR SBOM_UI_MOUNT_DIR BOMLENS_FETCH_ORIGINALS SBOM_PULL SBOM_IMAGE_TAR SBOM_EXTRA_CA_CERTS HTTP_PROXY HTTPS_PROXY NO_PROXY) do if /i "%K%"=="%%w" set "OK=1"
if not defined OK goto :eof
REM A real environment variable always wins over the file.
if defined %K% goto :eof
call :cfg_rtrim
REM Reject a value carrying a shell metacharacter. A whitelisted setting is
REM read back later as a bare %VAR% (UI_PORT in the port check, the browser
REM launcher, the docker run flags) — this is the one place every value
REM passes through before that happens, so it is where the check belongs.
REM Without it, a settings.txt line like "UI_PORT=1234 & <anything>" runs
REM <anything> the moment the value is expanded unquoted (verified: the
REM injected command ran twice, at the port check and the summary line).
set "BAD="
if not "%V:!=%"=="%V%" set "BAD=1"
if not "%V:&=%"=="%V%" set "BAD=1"
if not "%V:|=%"=="%V%" set "BAD=1"
if not "%V:<=%"=="%V%" set "BAD=1"
if not "%V:>=%"=="%V%" set "BAD=1"
if not "%V:^=%"=="%V%" set "BAD=1"
if defined BAD goto :eof
set "%K%=%V%"
goto :eof

:cfg_rtrim
if not defined V goto :eof
if not "%V:~-1%"==" " goto :eof
set "V=%V:~0,-1%"
goto :cfg_rtrim

REM --- language ------------------------------------------------------------
REM Mirrors electron/lib/i18n.mjs resolveLang(): SBOM_LANG wins, otherwise the
REM system locale, and anything that is not Korean falls back to English.
REM English default is also the fix for mojibake on a Japanese console: the
REM console FONT has no Hangul glyphs, so no codepage can render Korean there.
:detect_lang
if defined SBOM_LANG goto :lang_norm
for /f "tokens=1,2,3" %%a in ('reg query "HKCU\Control Panel\International" /v LocaleName 2^>nul') do if /i "%%a"=="LocaleName" set "SBOM_LANG=%%c"
REM No console-codepage fallback here: chcp 65001 above already replaced the
REM original codepage, so it can no longer tell us anything about the system.
:lang_norm
if not defined SBOM_LANG set "SBOM_LANG=en"
if /i "%SBOM_LANG:~0,2%"=="ko" (set "SBOM_LANG=ko") else (set "SBOM_LANG=en")
goto :eof

REM --- messages ------------------------------------------------------------
REM Two flat blocks instead of per-message if/else: inside a parenthesized block
REM every ")" in a message is a parser hazard, while `set "K=V"` neutralizes all
REM metacharacters. Keep the two blocks key-for-key identical (tests enforce it).
:load_msgs
if "%SBOM_LANG%"=="ko" goto :msgs_ko

set "M_SEP==========================================="
set "M_TITLE=  BomLens web UI"
set "M_URL=  Address:"
set "M_OUTDIR=  Results folder:"
set "M_CLOSE_HINT=  (closing this window stops the UI)"
set "M_PULL_1=  First run: downloading the scanner image (about 0.35 GB, 1.4 GB on disk)."
set "M_PULL_2=  The first scan of a project also fetches a language image (about 3 to 16 GB)."
set "M_PULL_3=  Image:"
set "M_LOAD_TAR=Loading the scanner image from a local file (no network needed):"
set "M_PORT_MOVED=Port was busy or reserved, moved to a free one:"
set "M_RUN_FAILED=[error] The UI container did not start correctly."
set "M_START_INTERRUPTED=BomLens UI start was interrupted."
set "M_STOPPED=BomLens has stopped."
set "M_PRESS=Press any key to close this window."
set "M_ERR_NO_DOCKER=[error] Docker is not installed, or not on PATH."
set "M_OPT_HEAD=  Free options on Windows:"
set "M_OPT_RANCHER=    - Rancher Desktop (GUI, works with this launcher): https://rancherdesktop.io/"
set "M_OPT_WSL=    - WSL2 + docker-ce (run bomlens.sh inside WSL): https://docs.docker.com/engine/install/"
set "M_OPT_DD=  Docker Desktop also works (larger organisations need a paid licence): https://www.docker.com/products/docker-desktop/"
set "M_HINT_CHECK=  For a summary of what is missing, double-click check-setup.bat"
set "M_ERR_NO_ENGINE=[error] The Docker engine is not running. Start Rancher Desktop or Docker Desktop, wait for its icon to settle, then try again."
set "M_ERR_MOUNT_MISSING=[error] SBOM_UI_MOUNT_DIR folder does not exist:"
set "M_ERR_MOUNT_BADCHAR=[error] SBOM_UI_MOUNT_DIR contains a character that cannot be passed to Docker safely. Please use a path without & ^ | < > percent or exclamation marks:"
set "M_ERR_CA_MISSING=[error] SBOM_EXTRA_CA_CERTS does not name a file. Point it at your proxy's CA bundle in PEM form, or remove it:"
set "M_ERR_CA_BADCHAR=[error] SBOM_EXTRA_CA_CERTS contains a character that cannot be passed to Docker safely. Please use a path without & ^ | < > commas, percent or exclamation marks:"
set "M_ERR_CA_NOT_PEM=[error] SBOM_EXTRA_CA_CERTS holds no PEM certificate (no -----BEGIN CERTIFICATE----- line). Export the proxy's CA as Base-64 (PEM):"
set "M_ERR_NO_IMAGE=[error] The scanner image is not present and SBOM_PULL is set to never:"
set "M_ERR_LOAD_FAILED=[error] Could not load the scanner image from the file:"
set "M_ERR_PULL_1=[error] Downloading the scanner image failed."
set "M_ERR_PULL_2=  If you are on a corporate network this is most likely a proxy."
set "M_ERR_PULL_3=  Note: the image is downloaded by the Docker daemon, not by this window, so setting HTTP_PROXY here has no effect."
set "M_ERR_PULL_4=  Configure the proxy in Docker Desktop: Settings - Resources - Proxies, or Rancher Desktop: Preferences - WSL - Proxy."
set "M_ERR_PULL_5=  No network at all? Ask your organiser for the offline image file and see bomlens.settings.example.txt (SBOM_IMAGE_TAR)."
set "M_ERR_NO_PORT=[error] Could not find a free port in this range:"
goto :eof

:msgs_ko
set "M_SEP==========================================="
set "M_TITLE=  BomLens 웹 UI"
set "M_URL=  주소:"
set "M_OUTDIR=  결과 저장 폴더:"
set "M_CLOSE_HINT=  (이 창을 닫으면 중지됩니다)"
set "M_PULL_1=  처음 실행이라 스캐너 이미지를 내려받습니다 (약 0.35GB, 디스크 사용량 1.4GB)."
set "M_PULL_2=  프로젝트를 처음 스캔할 때 언어별 이미지(약 3~16GB)를 한 번 더 내려받습니다."
set "M_PULL_3=  이미지:"
set "M_LOAD_TAR=로컬 파일에서 스캐너 이미지를 불러옵니다 (네트워크 불필요):"
set "M_PORT_MOVED=포트가 사용 중이거나 예약되어 있어 비어 있는 포트로 옮겼습니다:"
set "M_RUN_FAILED=[오류] UI 컨테이너가 정상적으로 시작되지 않았습니다."
set "M_START_INTERRUPTED=BomLens UI 시작이 중단되었습니다."
set "M_STOPPED=BomLens가 종료되었습니다."
set "M_PRESS=아무 키나 누르면 창이 닫힙니다."
set "M_ERR_NO_DOCKER=[오류] Docker가 설치되어 있지 않거나 PATH에 없습니다."
set "M_OPT_HEAD=  Windows에서 쓸 수 있는 무료 옵션:"
set "M_OPT_RANCHER=    - Rancher Desktop (GUI, 이 런처와 바로 동작): https://rancherdesktop.io/"
set "M_OPT_WSL=    - WSL2 + docker-ce (WSL 안에서 bomlens.sh 실행): https://docs.docker.com/engine/install/"
set "M_OPT_DD=  Docker Desktop도 동작합니다 (규모가 큰 조직은 유료 라이선스 필요): https://www.docker.com/products/docker-desktop/"
set "M_HINT_CHECK=  무엇이 문제인지 한눈에 보려면 check-setup.bat 을 더블클릭하세요."
set "M_ERR_NO_ENGINE=[오류] Docker 엔진이 실행 중이 아닙니다. Rancher Desktop / Docker Desktop을 켜고 아이콘이 안정된 뒤 다시 시도하세요."
set "M_ERR_MOUNT_MISSING=[오류] SBOM_UI_MOUNT_DIR 폴더가 없습니다:"
set "M_ERR_MOUNT_BADCHAR=[오류] SBOM_UI_MOUNT_DIR에 Docker로 안전하게 넘길 수 없는 문자가 있습니다. & ^ | < > 퍼센트 느낌표가 없는 경로를 사용해 주세요:"
set "M_ERR_CA_MISSING=[오류] SBOM_EXTRA_CA_CERTS가 가리키는 파일이 없습니다. 프록시의 CA 번들(PEM)을 지정하거나 이 설정을 지우세요:"
set "M_ERR_CA_BADCHAR=[오류] SBOM_EXTRA_CA_CERTS에 Docker로 안전하게 넘길 수 없는 문자가 있습니다. & ^ | < > 쉼표 퍼센트 느낌표가 없는 경로를 사용해 주세요:"
set "M_ERR_CA_NOT_PEM=[오류] SBOM_EXTRA_CA_CERTS 파일에 PEM 인증서(-----BEGIN CERTIFICATE----- 줄)가 없습니다. 프록시의 CA를 Base-64(PEM) 형식으로 내보내세요:"
set "M_ERR_NO_IMAGE=[오류] 스캐너 이미지가 없고 SBOM_PULL이 never로 설정되어 있습니다:"
set "M_ERR_LOAD_FAILED=[오류] 파일에서 스캐너 이미지를 불러오지 못했습니다:"
set "M_ERR_PULL_1=[오류] 스캐너 이미지 다운로드에 실패했습니다."
set "M_ERR_PULL_2=  사내 네트워크라면 프록시 때문일 가능성이 높습니다."
set "M_ERR_PULL_3=  참고: 이미지는 이 창이 아니라 Docker 데몬이 내려받으므로, 여기서 HTTP_PROXY를 설정해도 효과가 없습니다."
set "M_ERR_PULL_4=  Docker Desktop은 Settings - Resources - Proxies, Rancher Desktop은 Preferences - WSL - Proxy 에서 프록시를 설정하세요."
set "M_ERR_PULL_5=  네트워크가 아예 없나요? 오프라인 이미지 파일을 받아 bomlens.settings.example.txt의 SBOM_IMAGE_TAR을 참고하세요."
set "M_ERR_NO_PORT=[오류] 이 범위에서 비어 있는 포트를 찾지 못했습니다:"
goto :eof
