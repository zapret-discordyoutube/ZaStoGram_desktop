@echo off
rem ZaStoGram Release x64, as the "Telegram Desktop build" step of win.yml.
rem   build-telegram.bat [lto]    lto -> DESKTOP_APP_ENABLE_LTO=ON, as CI does for tags
rem The last line is "=== exit code: N ..."; zsg-release.sh reads the result from it.
call "%~dp0env.bat"
if errorlevel 1 (echo === exit code: 1 at %DATE% %TIME% === & exit /b 1)
powershell -NoProfile -ExecutionPolicy Bypass -File "%ZSG_VM_DIR%doctor.ps1" client
if errorlevel 1 (echo === exit code: 1 at %DATE% %TIME% === & exit /b 1)
set LTO=OFF
if /I "%~1"=="lto" set LTO=ON
echo === start %DATE% %TIME%  LTO=%LTO% ===
rem zsgnaive.dll (TLS/HTTP2/Naive/WebSocket, built from the private naive-core) is embedded into
rem Telegram.exe by CMake; without it the WSS and Naive transports cannot work, so a build must not start.
if not defined ZSG_NAIVE_LIBRARY if exist "%TBUILD%\zsg_naive\zsgnaive.dll" set "ZSG_NAIVE_LIBRARY=%TBUILD%\zsg_naive\zsgnaive.dll"
if not defined ZSG_NAIVE_LIBRARY (echo === ENVIRONMENT NOT READY: %TBUILD%\zsg_naive\zsgnaive.dll is missing === & echo === exit code: 1 at %DATE% %TIME% === & exit /b 1)

rem ZaStoGram's own Telegram API identity (line 1 api_id, line 2 api_hash) lives
rem next to the signing keys, outside git. The public tdesktop test pair gets
rem API_ID_PUBLISHED_FLOOD on login, so a build without the file must not start.
rem TDESKTOP_API_TEST=OFF is explicit: an old CMakeCache keeps ON and then the
rem test pair silently overrides the id passed below.
set "ZSG_API_FILE=%TBUILD%\DesktopPrivate\telegram_api.txt"
if not exist "%ZSG_API_FILE%" (echo === ENVIRONMENT NOT READY: %ZSG_API_FILE% is missing === & echo === exit code: 1 at %DATE% %TIME% === & exit /b 1)
set "ZSG_API_ID="
set "ZSG_API_HASH="
for /f "usebackq tokens=* delims=" %%a in ("%ZSG_API_FILE%") do (
 if not defined ZSG_API_ID (set "ZSG_API_ID=%%a") else if not defined ZSG_API_HASH (set "ZSG_API_HASH=%%a")
)
if not defined ZSG_API_HASH (echo === ENVIRONMENT NOT READY: telegram_api.txt must hold api_id and api_hash === & echo === exit code: 1 at %DATE% %TIME% === & exit /b 1)
if "%ZSG_API_ID%"=="4" (echo === ENVIRONMENT NOT READY: api_id is the public test id === & echo === exit code: 1 at %DATE% %TIME% === & exit /b 1)
if "%ZSG_API_ID%"=="17349" (echo === ENVIRONMENT NOT READY: api_id is the public tdesktop id === & echo === exit code: 1 at %DATE% %TIME% === & exit /b 1)

rem A Qt upgrade leaves find_program results of the removed Qt in CMakeCache
rem (QSB_EXECUTABLE, WINDEPLOYQT_EXECUTABLE -> Libraries\win64\Qt-<old>\bin, found
rem 2026-12-16 on 6.12.0 -> 6.12.1): every cached *_EXECUTABLE whose file is gone is reset
rem to <NAME>-NOTFOUND, so CMake looks the tool up again in the current Qt. The line is
rem rewritten, not removed: a "//" doc line must be followed by its entry, else the cache
rem fails to parse.
powershell -NoProfile -ExecutionPolicy Bypass -Command "$c = Join-Path $env:ZSG_REPO 'out\CMakeCache.txt'; if (Test-Path $c) { $n = 0; $l = @(Get-Content $c -Encoding UTF8 | ForEach-Object { if (($_ -match '^([A-Za-z0-9_]+_EXECUTABLE):FILEPATH=(.+)$') -and ($Matches[2] -notlike '*-NOTFOUND') -and -not (Test-Path -LiteralPath $Matches[2])) { $n++; $Matches[1] + ':FILEPATH=' + $Matches[1] + '-NOTFOUND' } else { $_ } }); if ($n) { 'reset ' + $n + ' stale tool path(s) in CMakeCache'; [IO.File]::WriteAllLines($c, [string[]]$l) } }"
rem CMAKE_AUTOGEN_PARALLEL: every file lookup on C: goes through one lock of bindflt.sys, so
rem 14 moc at once took 49 s against 0.6 s for 4 (profiled 2026-12-27); the default is one per core.
cd /d "%ZSG_REPO%\Telegram"
call configure.bat -G "Ninja Multi-Config" -D TDESKTOP_API_TEST=OFF -D TDESKTOP_API_ID=%ZSG_API_ID% -D TDESKTOP_API_HASH=%ZSG_API_HASH% ^
 -D CMAKE_CONFIGURATION_TYPES=Release ^
 -D DESKTOP_APP_ENABLE_LTO=%LTO% ^
 -D CMAKE_AUTOGEN_PARALLEL=4 ^
 -D CMAKE_C_COMPILER_LAUNCHER=sccache ^
 -D CMAKE_CXX_COMPILER_LAUNCHER=sccache ^
 -D CMAKE_COMPILE_WARNING_AS_ERROR=ON ^
 -D CMAKE_MSVC_DEBUG_INFORMATION_FORMAT= ^
 -D DESKTOP_APP_DISABLE_AUTOUPDATE=OFF ^
 -D ZASTOGRAM_PACKER=ON ^
 -D DESKTOP_APP_DISABLE_QT_PLUGINS=ON ^
 -D DESKTOP_APP_DISABLE_CRASH_REPORTS=OFF
if errorlevel 1 (echo === CONFIGURE FAILED === & echo === exit code: 1 at %DATE% %TIME% === & exit /b 1)

rem ZSG_BUILD_JOBS: 16 compilers fit into the VM's 60 GB of RAM (28 cores; it was 4 when the VM
rem had 20 GB). The one big link, Telegram.exe, runs after all of them.
if not defined ZSG_BUILD_JOBS set ZSG_BUILD_JOBS=16
rem -k 0: keep compiling after a failed object, so one run reports every error
rem (upstream-sync hands the whole list to its build fixer at once).
cmake --build ..\out --config Release --target Telegram Packer --parallel %ZSG_BUILD_JOBS% -- -k 0
set BUILD_EXIT=%ERRORLEVEL%
echo === exit code: %BUILD_EXIT% at %DATE% %TIME% ===
exit /b %BUILD_EXIT%
