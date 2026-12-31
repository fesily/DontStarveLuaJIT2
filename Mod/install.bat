@echo off
setlocal enabledelayedexpansion

REM DontStarveLuaJIT2 shell installer (Windows x64).
REM
REM Sole job: put the injection shell (Winmm.dll) and its app-local VC++
REM runtime (bin64\windows\*) into the game bin64. Winmm imports
REM MSVCP140/VCRUNTIME140/VCRUNTIME140_1 and the game's static WINMM import
REM resolves them at process init, so the shipped set must not depend on the
REM machine-wide redistributable. The rest of the package - Injector.dll,
REM plugins\, deps\, signatures_*.json - is shipped in place by the release
REM package. This script never stages or migrates mod files; under the package
REM root it only drops canonical .dll files that have a .pkg twin (see
REM clean_pkg_mirrors) and stray VC++ runtime dlls outside bin64\ (see
REM clean_stale_crt). The one file it writes
REM in the game data dir is the resolve pin
REM <game>\data\unsafedata\ds_luajit_injector.path - the
REM absolute path of the real module, overwritten on every install so a stale
REM pin can never keep loading a previous tree.

set "processes=dontstarve_steam_x64.exe dontstarve_dedicated_server_nullrenderer_x64.exe"

for %%p in (%processes%) do (
:waitloop
    tasklist /FI "IMAGENAME eq %%p" 2>NUL | "%SystemRoot%\System32\find.exe" /I "%%p" >NUL
    if !errorlevel! == 0 (
        echo [INFO] kill processes: %%p
        taskkill /F /IM "%%p" >NUL
        timeout /t 1 /nobreak >NUL 2>&1
        goto :waitloop
    )
)

REM The script's own folder decides source/destination; the caller's cwd is
REM irrelevant. mod_root is the package root (…\mods\<name> or the workshop
REM item folder …\workshop\content\322330\<id>).
REM Error handlers below use labels on purpose: an absolute path can contain
REM "(" / ")", which would break a parenthesized if-block that prints it.
set "mod_root=%~dp0"
if "%mod_root:~-1%"=="\" set "mod_root=%mod_root:~0,-1%"
set "source=%mod_root%\bin64\windows"

REM Anchor the relative destinations below at the package root.
pushd "%mod_root%" >NUL 2>&1
if errorlevel 1 goto err_pushd

echo %mod_root% | "%SystemRoot%\System32\find.exe" /I "workshop\content\322330" >NUL
if !errorlevel! == 0 (
    set "destination=..\..\..\..\common\Don't Starve Together\bin64"
) else (
    set "destination=..\..\bin64"
)

if not exist "%source%" goto err_source
if not exist "%destination%" goto err_destination

if /i "%1" == "uninstall" goto uninstall
goto install

:install
REM Winmm.dll is the only artifact this script installs.
set "shell_src="
if exist "%source%\Winmm.dll" set "shell_src=%source%\Winmm.dll"
if not defined shell_src if exist "%source%\winmm.dll" set "shell_src=%source%\winmm.dll"
if not defined shell_src goto err_no_shell

if not exist "%destination%\Winmm.dll" goto copy_shell
fc /b "%shell_src%" "%destination%\Winmm.dll" >NUL 2>&1
if not errorlevel 1 (
    echo [INFO] shell already up to date.
    goto install_runtime
)

:copy_shell
echo [INFO] install shell -^> %destination%\Winmm.dll
copy /Y "%shell_src%" "%destination%\Winmm.dll" >NUL
if errorlevel 1 goto err_copy
echo [INFO] install success

:install_runtime
REM One complete VC++ runtime set beside the shell. The exe directory is
REM searched first for Winmm's imports, and Injector.dll / plugins reach the
REM same copy through LOAD_LIBRARY_SEARCH_DEFAULT_DIRS (application dir) as
REM long as no copy exists earlier in their search (clean_stale_crt).
set "runtime_copied=0"
set "runtime_failed=0"
for %%F in ("%source%\*.dll") do (
    if exist "%%~fF" if /I not "%%~nxF"=="Winmm.dll" (
        copy /Y "%%~fF" "%destination%\%%~nxF" >NUL 2>&1
        if errorlevel 1 (
            set /a runtime_failed+=1
            echo [WARN] cannot install runtime -^> %destination%\%%~nxF
        ) else (
            set /a runtime_copied+=1
        )
    )
)
if !runtime_copied! gtr 0 echo [INFO] installed !runtime_copied! runtime dll^(s^) beside the shell
if !runtime_failed! gtr 0 goto err_copy
goto clean_pkg_mirrors

:clean_pkg_mirrors
REM "<name>.dll.pkg" is the durable copy; the canonical "<name>.dll" beside it is
REM a runtime derivative that the loader re-materializes from the twin before
REM LoadLibrary and refreshes by PE stamp. A leftover canonical file can still be
REM a stale build (older package, interrupted copy, manual drop), so every
REM install drops the ones that have a twin - ONLY those: a .dll without a .pkg
REM twin is the real module in a source/build layout and must survive. The
REM recursive scan covers plugin entries, co-located providers (sdk_*.dll) and
REM plugin-private deps (dj_backend.dll / Jolt.dll in plugins\plugin_*\ too).
REM bin64\ is skipped too; its shell ships as a plain .dll and is the copy source above.
REM Best effort: a file another process still maps only warns.
set "pkg_mirrors_removed=0"
set "pkg_mirrors_busy=0"
for /R "%mod_root%" %%F in (*.dll.pkg) do (
    set "pkg_mirror=%%~dpnF"
    set "pkg_mirror_in_bin64=0"
    if /I "!pkg_mirror:%~dp0bin64\=!" neq "!pkg_mirror!" set "pkg_mirror_in_bin64=1"
    if "!pkg_mirror_in_bin64!"=="0" (
        if exist "!pkg_mirror!" (
            del /Q /F "!pkg_mirror!" >NUL 2>&1
            if exist "!pkg_mirror!" (
                set /a pkg_mirrors_busy+=1
                echo [WARN] cannot remove materialized dll -^> !pkg_mirror!
            ) else (
                set /a pkg_mirrors_removed+=1
            )
        )
    )
)
if !pkg_mirrors_removed! gtr 0 echo [INFO] removed !pkg_mirrors_removed! materialized dll^(s^) whose .pkg twin is authoritative
if !pkg_mirrors_busy! gtr 0 echo [WARN] !pkg_mirrors_busy! dll^(s^) still in use - the loader keeps the mapped copy until the next boot
goto clean_stale_crt

:clean_stale_crt
REM A runtime dll at the mod root (Injector's DLL_LOAD_DIR), under deps\ or in a
REM plugin package directory (USER_DIRS, including co-located providers/private
REM deps) is found before the application directory and would map a second CRT
REM copy next to bin64's set. bin64\ is the only place that keeps them.
set "stale_crt=0"
for %%F in ("%mod_root%\msvcp140*.dll" "%mod_root%\vcruntime140*.dll" "%mod_root%\concrt140*.dll") do (
    if exist "%%~fF" (
        del /Q /F "%%~fF" >NUL 2>&1
        if not exist "%%~fF" set /a stale_crt+=1
    )
)
for %%D in ("%mod_root%\deps" "%mod_root%\plugins") do if exist "%%~fD" call :purge_crt_tree "%%~fD"
if !stale_crt! gtr 0 echo [INFO] removed !stale_crt! stray runtime dll^(s^) from the mod tree
goto write_marker

:write_marker
REM The loader's resolve pin - ds_luajit_injector.path - lives in
REM <game>\data\unsafedata: one UTF-8 line with the absolute path of the real
REM module. The shell resolves from that pin before it scans any mod folder, so
REM every install overwrites it with the module in this folder - a marker left by
REM a previous install (another library, a removed package) can never keep
REM loading a different tree. Nothing else in that folder is touched: the boot
REM log is truncated by the shell at boot and luajit_plugins.json is user state.
REM PowerShell does the write on purpose: cmd's redirection emits the console
REM code page while the shell decodes the marker as UTF-8, so a non-ASCII install
REM path would pin garbage. Values travel through the environment (UTF-16 in the
REM kernel, no re-encoding) - never through the command line.
for %%I in ("%destination%\..\data\unsafedata") do set "data_dir=%%~fI"
set "DSJ_MARKER_FILE=%data_dir%\ds_luajit_injector.path"
set "DSJ_MARKER_TARGET=%mod_root%\Injector.dll"
if not exist "%DSJ_MARKER_TARGET%" if not exist "%DSJ_MARKER_TARGET%.pkg" (
    REM Delayed expansion for the path: %-expansion is re-parsed inside this
    REM block, so a parenthesis in the folder name would break it.
    echo [WARN] real module missing in !mod_root! - marker not written
    goto end
)
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$e=$env:DSJ_MARKER_FILE; $t=$env:DSJ_MARKER_TARGET; try { $ErrorActionPreference='Stop'; [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($e)); [IO.File]::WriteAllText($e, $t + [char]10, (New-Object System.Text.UTF8Encoding($false))) } catch { exit 1 }"
if errorlevel 1 (
    echo [WARN] cannot write !DSJ_MARKER_FILE! - an earlier marker, if any, keeps pinning its tree; delete it by hand
    goto end
)
echo [INFO] marker -^> !DSJ_MARKER_TARGET!
goto end

:uninstall
REM Remove the shell. The legacy marker is dropped too: the shell rewrites it
REM once it resolves the Injector, and a stale one would pin a wrong path.
echo [INFO] removing injector shell from %destination% ...
del /Q /F "%destination%\winmm.dll" >NUL 2>NUL
del /Q /F "%destination%\Winmm.dll" >NUL 2>NUL
REM The app-local VC++ runtime (msvcp140/vcruntime140/...) stays in bin64:
REM uninstall only removes the shell, and a redistributable is not this
REM script's to delete.
del /Q /F "%destination%\..\data\unsafedata\ds_luajit_injector.path" >NUL 2>NUL
echo [INFO] removing success
goto end

:purge_crt_tree
for /R "%~1" %%F in (msvcp140*.dll vcruntime140*.dll concrt140*.dll) do (
    if exist "%%~fF" (
        del /Q /F "%%~fF" >NUL 2>&1
        if not exist "%%~fF" set /a stale_crt+=1
    )
)
goto :eof

:err_pushd
echo [ERROR] cannot enter package root:
echo         %mod_root%
goto err_end

:err_source
echo [ERROR] source directory not find:
echo         %source%
goto err_end

:err_destination
echo [ERROR] destination directory not find:
echo         %destination%
goto err_end

:err_no_shell
echo [ERROR] inject shell missing, no Winmm.dll / winmm.dll under:
echo         %source%
goto err_end

:err_copy
echo [ERROR] install shell / runtime dll failed
goto err_end

:err_end
timeout /t 5 >NUL 2>&1
exit /b 1

:end
timeout /t 5 >NUL 2>&1
exit /b 0
