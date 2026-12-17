#!/bin/bash

# DontStarveLuaJIT2 shell installer (macOS x86_64).
#
# Same contract as install_linux.sh: this script owns the game-side injection
# shell only. The rest of the package - libInjector.dylib, plugins/, deps/,
# signatures_*.json - ships in place and is never staged or deleted here.
#
# The macOS bundle differs from the Windows/Linux layout in four ways:
#   * the game root is <app>/Contents (MacOS/, data/, mods/), not <game>/bin64;
#   * the shell is loaded through DYLD_INSERT_LIBRARIES, which needs the game
#     binary to carry com.apple.security.cs.allow-dyld-environment-variables and
#     com.apple.security.cs.disable-library-validation (this script checks that);
#   * the game's own binary has to be renamed and replaced by a wrapper, exactly
#     like the Linux launchers;
#   * the shell must NOT be copied inside the .app: dyld refuses to load a dylib
#     from a Developer-ID bundle ("library load disallowed by system policy",
#     even ad-hoc signed and even with disable-library-validation), so the
#     wrapper points DYLD_INSERT_LIBRARIES at the stub in the mod folder.
#
# Writing inside <app>.app/Contents requires sudo or the terminal holding the
# "App Management" permission; failures below say which one is missing.

# Needs bash (arrays + `local`); re-exec instead of dying with a dash syntax
# error when started as `sh install_macos.sh`.
if [ -z "${BASH_VERSION:-}" ]; then
    exec bash "$0" "$@"
fi

if [ "$(uname -s)" != "Darwin" ]; then
    echo "[ERROR] install_macos.sh is for macOS; use install_linux.sh / install.bat"
    exit 1
fi

processes=("dontstarve_steam" "dontstarve_dedicated_server_nullrenderer")

for process in "${processes[@]}"; do
    pid=$(pgrep -x "$process" 2>/dev/null)
    if [ -n "$pid" ]; then
        echo "[INFO] Terminating process: $process (PID: $pid)"
        kill -INT "$pid"
        sleep 1
    fi
done

# The script's own folder decides source/destination; the caller's cwd is
# irrelevant (logical pwd keeps a symlinked mod folder path intact).
script_dir=$(cd -- "$(dirname -- "$0")" && pwd) || exit 1
source="$script_dir/bin64/osx"

if echo "$script_dir" | grep -q "workshop/content/322330"; then
    game_root="$script_dir/../../../../common/Don't Starve Together/dontstarve_steam.app/Contents"
else
    game_root="$script_dir/../../dontstarve_steam.app/Contents"
fi
destination="$game_root/MacOS"

if [ ! -d "$source" ]; then
    echo "[ERROR] Source directory does not exist: $source"
    exit 1
fi
if [ ! -d "$destination" ]; then
    echo "[ERROR] Destination directory does not exist: $destination"
    echo "[ERROR] pass the app bundle layout above, or install into <game>/mods/<folder>"
    exit 1
fi
destination=$(cd "$destination" && pwd) || exit 1
game_root=$(dirname "$destination")

# The shell writes its boot log outside the bundle: every file under Contents/ is
# sealed by the signature, and a log rewritten on each launch breaks that seal.
boot_log_file="${HOME:-/tmp}/Library/Logs/DontStarveLuaJIT/ds_luajit_boot.log"
marker="$game_root/data/unsafedata/ds_luajit_injector.path"

# The stub only receives DYLD_INSERT_LIBRARIES when the (hardened) game binary
# opts in; without both entitlements dyld silently drops the variable and the
# game would look "installed" while never loading the mod.
entitlement_check() {
    local exe="$destination/dontstarve_steam_1"
    if [ ! -f "$exe" ] || ! /usr/bin/file -b "$exe" 2>/dev/null | grep -q Mach-O; then
        exe="$destination/dontstarve_steam"
    fi
    if [ ! -f "$exe" ] || ! /usr/bin/file -b "$exe" 2>/dev/null | grep -q Mach-O; then
        echo "[CHECK] entitlements: game binary not found"
        return 1
    fi
    local ents
    ents=$(codesign -d --entitlements :- "$exe" 2>/dev/null)
    local fail=0
    for key in com.apple.security.cs.allow-dyld-environment-variables \
               com.apple.security.cs.disable-library-validation; do
        if printf '%s' "$ents" | grep -q "$key"; then
            echo "[CHECK] entitlements: $key ok"
        else
            echo "[CHECK] entitlements: $key MISSING -> DYLD_INSERT_LIBRARIES is ignored"
            fail=1
        fi
    done
    if [ "$fail" != "0" ]; then
        echo "[CHECK]         re-sign the app per README (macOS section) and re-run"
    fi
    return $fail
}

# Every non-system dependency must resolve under the module's own rpath set
# (@loader_path/deps next to the mod, @executable_path/../Library for Steam's
# libsteam_api.dylib). An absolute build path here means a broken package.
deps_check() {
    local file="$1"
    local base dir fail=0
    base=$(basename "$file")
    dir=$(dirname "$file")
    echo "[CHECK] deps  : $base"
    local rpaths own_id
    rpaths=$(otool -l "$file" | awk '/LC_RPATH/{getline; getline; print $2}')
    # otool -L prints the install id (LC_ID_DYLIB) as its second line; that is the
    # module naming itself, not a dependency.
    own_id=$(otool -D "$file" 2>/dev/null | tail -n +2)
    while read -r lib; do
        if [ -n "$own_id" ] && [ "$lib" = "$own_id" ]; then
            continue
        fi
        case "$lib" in
            /usr/lib/*|/System/*|/usr/lib) continue ;;
            @executable_path/../Library/*) continue ;;  # shipped by the game
            @loader_path/*)
                if [ ! -e "$dir/${lib#@loader_path/}" ]; then
                    echo "[CHECK]         missing ${lib#@loader_path/}"
                    fail=1
                fi
                ;;
            @rpath/*)
                local name="${lib#@rpath/}" hit=""
                local rp
                while read -r rp; do
                    [ -n "$rp" ] || continue
                    case "$rp" in
                        @loader_path) hit="$dir/$name" ;;
                        @loader_path/*) hit="$dir/${rp#@loader_path/}/$name" ;;
                        # Contents/Library next to Contents/MacOS ships Steam's dylib.
                        @executable_path/*) hit="$rp" ;;
                        *) continue ;;
                    esac
                    [ -e "$hit" ] && break
                    hit=""
                done <<< "$rpaths"
                if [ -z "$hit" ]; then
                    echo "[CHECK]         unresolved $lib (rpaths: $(printf '%s' "$rpaths" | tr '\n' ' '))"
                    fail=1
                fi
                ;;
            *)
                echo "[CHECK]         non-relocatable dependency: $lib"
                fail=1
                ;;
        esac
    done < <(otool -L "$file" | tail -n +2 | awk '{print $1}')
    return $fail
}

static_check() {
    local stub="$script_dir/bin64/osx/shell/libInjector.dylib"
    local real="$script_dir/libInjector.dylib"
    local fail=0

    echo "[CHECK] shell : $stub"
    if [ -f "$stub" ]; then
        echo "[CHECK]         ok ($(stat -f%z "$stub" 2>/dev/null || echo '?') bytes)"
    else
        echo "[CHECK]         MISSING"
        fail=1
    fi

    echo "[CHECK] module: $real"
    if [ -f "$real" ]; then
        echo "[CHECK]         ok ($(stat -f%z "$real" 2>/dev/null || echo '?') bytes)"
    else
        echo "[CHECK]         MISSING"
        fail=1
    fi

    echo "[CHECK] marker: $marker"
    if [ -f "$marker" ]; then
        local pinned
        pinned=$(head -n1 "$marker" 2>/dev/null)
        if [ "$pinned" = "$real" ]; then
            echo "[CHECK]         ok -> $pinned"
        else
            echo "[CHECK]         MISMATCH -> ${pinned:-<empty>} (expected $real)"
            fail=1
        fi
    else
        echo "[CHECK]         MISSING"
        fail=1
    fi

    if [ -f "$real" ] && command -v otool >/dev/null 2>&1; then
        deps_check "$real" || fail=1
        if [ -f "$stub" ]; then
            deps_check "$stub" || fail=1
        fi
    fi
    entitlement_check || fail=1
    return $fail
}

# A launch report: the static checks cannot prove dyld accepted the shell, so
# this prints what the last real launch wrote (the shell truncates the log at
# boot and records stub -> module -> HookStartupEntry there).
launch_report() {
    echo "[SELFTEST] boot log: $boot_log_file"
    if [ -f "$boot_log_file" ]; then
        sed 's/^/[SELFTEST]   /' "$boot_log_file"
        if grep -q "shell(stub): HookStartupEntry OK" "$boot_log_file"; then
            echo "[SELFTEST] OK: stub -> real module -> HookStartupEntry"
            return 0
        fi
        echo "[SELFTEST] FAILED: the shell did not reach HookStartupEntry (see above)"
        return 1
    fi
    echo "[SELFTEST] no boot log yet - launch the game once, then re-run this"
    return 1
}

uninstall() {
    echo "[INFO] removing injector shell from $destination ..."
    rm -f "$destination/libInjector.dylib"   # pre-3.6 in-bundle shell
    rm -f "$marker"
    for bin in "${processes[@]}"; do
        if [ -f "$destination/${bin}_1" ]; then
            rm -f "$destination/$bin"
            mv -f "$destination/${bin}_1" "$destination/$bin" && echo "[INFO] restored original $bin"
        fi
    done
    echo "[INFO] removing success"
    exit 0
}

if [ "${1:-}" = "uninstall" ]; then
    uninstall
fi

if [ "${1:-}" = "selftest" ]; then
    static_check || true
    launch_report
    exit $?
fi

# 1) Shell: the stub stays in the package. Copying it into the .app is refused
#    by dyld/AMFI at load time (system policy for bundle-resident code).
echo "[INFO] shell stays in the package -> $source/shell/libInjector.dylib"
shell_src=""
if [ -f "$source/shell/libInjector.dylib" ]; then
    shell_src="$source/shell/libInjector.dylib"
elif [ -f "$source/stub/libInjector.dylib" ]; then
    shell_src="$source/stub/libInjector.dylib"
fi
if [ -z "$shell_src" ]; then
    echo "[ERROR] inject shell missing: no stub libInjector.dylib under $source/shell"
    exit 1
fi
# Leftover from an older install that copied it into the bundle.
if [ -f "$destination/libInjector.dylib" ] && rm -f "$destination/libInjector.dylib" 2>/dev/null; then
    echo "[INFO] removed legacy in-bundle shell"
fi

# 2) Launchers: DYLD_INSERT_LIBRARIES=<bundle>/MacOS/libInjector.dylib. The real
#    binaries are kept as *_1; a second run sees the small wrapper and skips.
launcher() {
    local bin="$1"
    local real="$destination/$bin"
    local kept="$destination/${bin}_1"
    if [ ! -f "$real" ]; then
        echo "skip rewrite $bin (missing)"
        return 0
    fi
    if [ "$(stat -f%z "$real" 2>/dev/null || echo 0)" -le 1048576 ]; then
        echo "skip rewrite $bin (already a wrapper)"
        return 0
    fi
    if ! mv "$real" "$kept" 2>/dev/null; then
        echo "[ERROR] cannot rename $bin inside the app bundle (sudo / App Management)"
        return 1
    fi
    cat > "$real" <<'EOF'
#!/bin/bash
# DontStarveLuaJIT2 launcher: preloads the mod-folder injection shell.
here="$(cd -- "$(dirname -- "$0")" && pwd)"
export DYLD_INSERT_LIBRARIES="@@STUB@@"
exec "$here/@@BIN@@_1" "$@"
EOF
    # The heredoc is quoted so the placeholders survive; substitute per target.
    sed -i '' -e "s|@@STUB@@|$shell_src|" -e "s/@@BIN@@/$bin/" "$real" 2>/dev/null ||
        /usr/bin/sed -i '' -e "s|@@STUB@@|$shell_src|" -e "s/@@BIN@@/$bin/" "$real"
    chmod +x "$real"
    echo "rewrite $bin success"
}

launcher dontstarve_steam || exit 1
launcher dontstarve_dedicated_server_nullrenderer || exit 1

# 3) Injector resolve pin: one UTF-8 line with the absolute path of the real
#    module, overwritten on every install so a stale pin can never keep loading
#    a previous tree.
data_dir="$game_root/data/unsafedata"
if [ ! -f "$script_dir/libInjector.dylib" ]; then
    echo "[WARN] real module missing: $script_dir/libInjector.dylib - marker not written"
elif mkdir -p "$data_dir" && printf '%s\n' "$script_dir/libInjector.dylib" > "$marker" 2>/dev/null; then
    if [ "$(id -u)" = "0" ]; then
        chown "$(stat -f '%u:%g' "$game_root" 2>/dev/null || echo 0:0)" "$data_dir" "$marker" 2>/dev/null || true
    fi
    echo "[INFO] marker -> $script_dir/libInjector.dylib"
else
    echo "[WARN] cannot write $marker - an earlier marker, if any, keeps pinning its tree; delete it by hand"
fi

echo "[INFO] Operation completed successfully"
echo
static_check && echo "[CHECK] install OK" || echo "[CHECK] problems found (see above)"
echo "[INFO] If luajit still does not take effect, read: $boot_log_file"
echo "[INFO] Re-check any time: ./install_macos.sh selftest   Uninstall: ./install_macos.sh uninstall"
exit 0
