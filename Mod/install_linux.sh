#!/bin/bash

# DontStarveLuaJIT2 shell installer (Linux x64 / x86).
#
# Sole job: install the injection shell - the stub libInjector.so into the
# game's bin64/lib64 (x64) or bin/lib32 (x86) plus the LD_PRELOAD launchers.
# The rest of the package - libInjector.so, plugins/, deps/, signatures_*.json
# - is shipped in place by the release package. This script never stages,
# migrates or deletes mod files. The one thing it writes in the game data dir is
# the resolve pin <game>/data/unsafedata/ds_luajit_injector.path: one UTF-8 line
# with the absolute path of the real module, overwritten on every install so a
# stale pin can never keep loading a previous tree.

# Needs bash (arrays + `local`); re-exec instead of dying with a dash syntax
# error when started as `sh install_linux.sh`.
if [ -z "${BASH_VERSION:-}" ]; then
    exec bash "$0" "$@"
fi

script_dir=$(cd -- "$(dirname -- "$0")" && pwd) || exit 1

# Select the x64 (bin64/lib64) or x86 (bin/lib32) payload. Prefer an explicit
# x86 shell in bin/linux/lib32 when the tree also carries older x64 files;
# stock x64 packages remain bit-for-bit compatible.
if [ -f "$script_dir/bin/linux/lib32/libInjector.so" ] || { [ -d "$script_dir/bin/linux" ] && [ ! -d "$script_dir/bin64/linux" ]; }; then
    bindir="bin"
    libdir="lib32"
    exe_suffix=""
    process_suffix=""
elif [ -d "$script_dir/bin64/linux" ]; then
    bindir="bin64"
    libdir="lib64"
    exe_suffix="_x64"
    process_suffix="_x64"
elif [ -d "$script_dir/bin/linux" ]; then
    bindir="bin"
    libdir="lib32"
    exe_suffix=""
    process_suffix=""
else
    echo "[ERROR] No payload under $script_dir/bin64/linux or $script_dir/bin/linux"
    exit 1
fi

# List of processes to check
processes=("dontstarve_steam${process_suffix}" "dontstarve_dedicated_server_nullrenderer${process_suffix}")

# Terminate running processes
for process in "${processes[@]}"; do
    pid=$(pgrep -f "$process" 2>/dev/null)
    if [ -n "$pid" ]; then
        echo "[INFO] Terminating process: $process (PID: $pid)"
        kill -INT "$pid"
        sleep 1 # Wait for the process to fully terminate
    fi
done

source="$script_dir/${bindir}/linux"

if echo "$script_dir" | grep -q "workshop/content/322330"; then
    destination="$script_dir/../../../../common/Don't Starve Together/${bindir}"
else
    destination="$script_dir/../../${bindir}"
fi

# Verify if the source directory exists
if [ ! -d "$source" ]; then
    echo "[ERROR] Source directory does not exist: $source"
    exit 1
fi

# Verify if the destination directory exists
if [ ! -d "$destination" ]; then
    echo "[ERROR] Destination directory does not exist: $destination"
    exit 1
fi
# Absolute: the launcher rewrite and the check paths must not depend on the
# current directory anymore.
destination=$(cd "$destination" && pwd) || exit 1

# Boot-log location the loader writes (see docs/plugin-system.md).
game_root=$(dirname "$destination")
boot_log_file="$game_root/data/unsafedata/ds_luajit_boot.log"

# Static post-install check: the shell the installer owns, the real module the
# package ships, and unresolved dependencies.
static_check() {
    local stub="$destination/$libdir/libInjector.so"
    local real="$script_dir/libInjector.so"
    local fail=0

    echo "[CHECK] shell : $stub"
    if [ -f "$stub" ]; then
        echo "[CHECK]         ok ($(stat -c%s "$stub" 2>/dev/null || echo '?') bytes)"
    else
        echo "[CHECK]         MISSING"
        fail=1
    fi

    echo "[CHECK] module: $real"
    if [ -f "$real" ]; then
        echo "[CHECK]         ok ($(stat -c%s "$real" 2>/dev/null || echo '?') bytes)"
    else
        echo "[CHECK]         MISSING"
        fail=1
    fi

    # The resolve pin this installer just wrote: one line, the module above.
    local marker="$game_root/data/unsafedata/ds_luajit_injector.path"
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

    if [ -f "$real" ] && command -v ldd >/dev/null 2>&1; then
        # Mirror the launcher env: libsteam_api.so comes from the game's lib dir.
        local ldd_out
        ldd_out=$(LD_LIBRARY_PATH="$destination/$libdir:$script_dir/deps${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" ldd "$real" 2>&1)
        local unresolved
        unresolved=$(printf '%s\n' "$ldd_out" | grep -c "not found")
        if [ "$unresolved" = "0" ]; then
            echo "[CHECK] ldd  : all dependencies resolved"
        else
            echo "[CHECK] ldd  : $unresolved unresolved line(s):"
            printf '%s\n' "$ldd_out" | grep "not found" | sed 's/^/[CHECK]         /'
            if printf '%s\n' "$ldd_out" | grep -q "GLIBC_2"; then
                echo "[CHECK]         hint: this distro is too old for the shipped binaries"
            fi
            fail=1
        fi
    fi
    return $fail
}

# Live probe: load the stub (and through it the real module) in a throwaway
# process. Opt-in (`install_linux.sh selftest`) because it runs the injector's
# boot path outside the game; DS_LUAJIT_FORCE_NO_CORE_VM=1 keeps it light.
live_probe() {
    local stub="$destination/$libdir/libInjector.so"
    if [ ! -f "$stub" ]; then
        echo "[SELFTEST] stub missing; run the installer first"
        return 1
    fi

    # Probe binary inside the game bin directory, so the stub derives the real
    # game root (marker / mods scan) exactly like an actual launch would. On
    # x86 the dedicated-server crash reporter is a small 32-bit ELF that exits
    # immediately; x64 uses /bin/true.
    local probe="$destination/.ds_luajit_selftest_probe"
    local probe_src="/bin/true"
    if [ "$bindir" = "bin" ]; then
        if [ -x "$destination/dst_crashreporter" ]; then
            probe_src="$destination/dst_crashreporter"
        else
            echo "[SELFTEST] no 32-bit probe binary available; run static_check instead"
            return 1
        fi
    fi
    [ -x "$probe_src" ] || probe_src="/bin/echo"
    if ! cp -f "$probe_src" "$probe"; then
        echo "[SELFTEST] cannot stage a probe binary in $destination"
        return 1
    fi
    chmod +x "$probe"

    echo "[SELFTEST] loading the stub through a throwaway process ..."
    local out
    out=$(DS_LUAJIT_FORCE_NO_CORE_VM=1 \
          LD_LIBRARY_PATH="$destination/$libdir:$script_dir/deps${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
          LD_PRELOAD="$stub" \
          "$probe" 2>&1 || true)
    rm -f "$probe"
    printf '%s\n' "$out" | sed 's/^/[SELFTEST] /'

    echo "[SELFTEST] boot log: $boot_log_file"
    if [ -f "$boot_log_file" ]; then
        sed 's/^/[SELFTEST]   /' "$boot_log_file"
    fi
    if printf '%s\n' "$out" | grep -q "stub: HookStartupEntry OK"; then
        echo "[SELFTEST] OK: stub -> real module -> HookStartupEntry"
        return 0
    fi
    echo "[SELFTEST] FAILED: stub could not load the real module (see above / boot log)"
    return 1
}

uninstall() {
    # Remove the game stub + the legacy marker, and undo the launcher rewrite
    # so the game starts again without the shell.
    echo "[INFO] removing injector shell from $destination ..."
    rm -f "$destination/$libdir/libInjector.so"
    rm -f "$game_root/data/unsafedata/ds_luajit_injector.path"
    for bin in "dontstarve_steam${exe_suffix}" "dontstarve_dedicated_server_nullrenderer${exe_suffix}"; do
        if [ -f "$destination/${bin}_1" ]; then
            mv -f "$destination/${bin}_1" "$destination/$bin" && echo "[INFO] restored original $bin"
        fi
    done
    echo "[INFO] removing success"
    exit 0
}

# Rewrite one game executable into a position-independent LD_PRELOAD launcher.
# The original ELF is kept as <name>_1; a second run sees the small wrapper
# script and skips it.
rewrite_launcher() {
    local name="$1"
    local target="$destination/$name"
    local real="${name}_1"

    if [ -f "$target" ] && [ "$(stat -c%s "$target")" -gt 1048576 ]; then
        mv "$target" "$destination/$real"
        cat > "$target" <<LAUNCHER
#!/bin/sh
set -eu
bin_dir=\$(CDPATH= cd -- "\$(dirname -- "\$0")" && pwd)
mod_root="$script_dir"
[ -d "\$mod_root/deps" ] || mod_root="\$bin_dir/../mods/DontStarveLuaJIT2"
export LD_LIBRARY_PATH="\$bin_dir/${libdir}:\$mod_root/deps\${LD_LIBRARY_PATH:+:\$LD_LIBRARY_PATH}"
export LD_PRELOAD="\$bin_dir/${libdir}/libInjector.so"
cd "\$bin_dir"
exec "\$bin_dir/${real}" "\$@"
LAUNCHER
        chmod +x "$target"
        echo "rewrite $name success"
    else
        echo "skip rewrite $name."
    fi
}

if [ "${1:-}" = "uninstall" ]; then
    uninstall
fi

if [ "${1:-}" = "selftest" ]; then
    static_check || true
    live_probe
    exit $?
fi

# 1) Shell: stub into game bin64/lib64 (x64) or bin/lib32 (x86) - the only
#    artifact this script installs.
echo "[INFO] install shell -> $destination/$libdir"
mkdir -p "$destination/$libdir"
shell_src=""
if [ -f "$source/$libdir/libInjector.so" ]; then
    shell_src="$source/$libdir/libInjector.so"
elif [ -f "$source/stub/libInjector.so" ]; then
    # legacy/alternate package layout
    shell_src="$source/stub/libInjector.so"
elif [ -f "$source/shell/libInjector.so" ]; then
    # macOS-style package layout (if reused)
    shell_src="$source/shell/libInjector.so"
fi
if [ -z "$shell_src" ]; then
    echo "[ERROR] inject shell missing: no stub libInjector.so under $source/$libdir (or stub/shell)"
    exit 1
fi
if [ -f "$destination/$libdir/libInjector.so" ] && cmp -s "$shell_src" "$destination/$libdir/libInjector.so"; then
    echo "[INFO] shell already up to date."
else
    cp -a "$shell_src" "$destination/$libdir/libInjector.so"
    if [ $? -ne 0 ]; then
        echo "[ERROR] install shell failed"
        exit 1
    fi
fi

# 2) Launchers: LD_PRELOAD=<bin>/<libdir>/libInjector.so (stub). The real
#    binaries are kept as *_1, so a second run sees the small wrapper and skips.
cd "$destination" || exit 1

rewrite_launcher "dontstarve_steam${exe_suffix}"
rewrite_launcher "dontstarve_dedicated_server_nullrenderer${exe_suffix}"

# 3) Injector resolve pin: <game>/data/unsafedata/ds_luajit_injector.path holds
#    one UTF-8 line with the absolute path of the real module. The shell resolves
#    from that pin before it scans any mod folder, so every install overwrites it
#    with the module it just deployed - a pin left by a previous install (another
#    library, a removed package) can never keep loading a different tree. Nothing
#    else in that folder is touched: the shell truncates the boot log at boot and
#    luajit_plugins.json is user state.
data_dir="$game_root/data/unsafedata"
marker="$data_dir/ds_luajit_injector.path"
if [ ! -f "$script_dir/libInjector.so" ]; then
    echo "[WARN] real module missing: $script_dir/libInjector.so - marker not written"
elif mkdir -p "$data_dir" && printf '%s\n' "$script_dir/libInjector.so" > "$marker" 2>/dev/null; then
    # Running as root (root-owned Steam library) would leave the folder and the
    # pin root-owned, and the game user could then neither truncate the boot log
    # nor refresh the pin - hand both to whoever owns the game root.
    if [ "$(id -u)" = "0" ]; then
        chown "$(stat -c '%u:%g' "$game_root" 2>/dev/null || echo 0:0)" "$data_dir" "$marker" 2>/dev/null || true
    fi
    echo "[INFO] marker -> $script_dir/libInjector.so"
else
    echo "[WARN] cannot write $marker - an earlier marker, if any, keeps pinning its tree; delete it by hand"
fi

echo "[INFO] Operation completed successfully"
echo
static_check && echo "[CHECK] install OK" || echo "[CHECK] problems found (see above)"
echo "[INFO] If luajit still does not take effect, read: $boot_log_file"
echo "[INFO] Re-check any time: ./install_linux.sh selftest   Uninstall: ./install_linux.sh uninstall"
exit 0
