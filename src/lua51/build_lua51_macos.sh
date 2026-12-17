#!/bin/bash
# Build the macOS *reference* Lua VM: deps/liblua51.dylib.
#
# Why a pinned toolchain: the signature matcher compares this module's function
# bodies against the game's statically linked Lua, so the codegen must match the
# engine's. Mach-O carries no `.comment` section (unlike ELF, where the Linux
# build is pinned to GCC 9.4.0 -- see Dockerfile), so the toolchain was recovered
# from two hard facts plus a byte-match sweep:
#
#   1. LC_VERSION_MIN_MACOSX of all three engine executables:
#        minos 10.13.0, sdk 13.3.0     -> macOS 13.3 SDK (Xcode 14.3.x era)
#   2. Codegen sweep against already-verified export anchors (r181048-style
#      "body must be byte identical modulo relocations"):
#        clang 21 -O2  40/54 anchors, 2/8 short-body exports matchable
#        clang 14 -O2  40/54,          2/8
#        clang 14 -Os  49/54,          6/8
#      and, end to end, clang 14 -Os takes the in-engine pipeline from
#      60/71 with 6 order violations to 71/71 with 0.
#
# So the engine's Lua is built at -Os with a clang of the 14 generation
# (Apple clang 14.0.3 / Xcode 14.3 is the exact candidate; Homebrew llvm@14 is
# codegen-equivalent for these files and is what this script uses).
#
# Usage:
#   ./build_lua51_macos.sh            # build + install into ../../Mod/deps
#   CLANG=/path/to/clang ./build_lua51_macos.sh
set -euo pipefail

cd "$(dirname "$0")"
ROOT="$(cd ../.. && pwd)"
OUT="$ROOT/Mod/deps/liblua51.dylib"
SDK="$(xcrun --show-sdk-path)"

if [ -z "${CLANG:-}" ]; then
    for candidate in \
        /opt/homebrew/opt/llvm@14/bin/clang \
        /usr/local/opt/llvm@14/bin/clang \
        "$(xcrun --find clang)"; do
        if [ -x "$candidate" ]; then
            CLANG="$candidate"
            break
        fi
    done
fi
[ -x "$CLANG" ] || { echo "[lua51] no clang found" >&2; exit 1; }
echo "[lua51] clang: $CLANG"
"$CLANG" --version | head -1

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# -Os is what the engine's Lua was built with; -fomit-frame-pointer matches the
# shipped engine bodies (a frame-pointer build matches nothing).
# -D_Float16=float: newer SDK math.h uses _Float16, which clang 14 rejects for
# an x86_64 target; only inline header math is affected.
for src in src/l*.c; do
    case "$src" in
        src/lua.c|src/luac.c) continue ;;
    esac
    "$CLANG" -target x86_64-apple-macos10.13 -isysroot "$SDK" -D_Float16=float \
        -c -Os -fomit-frame-pointer -fno-strict-aliasing -DDST -w \
        -I src "$src" -o "$WORK/$(basename "$src" .c).o"
done

# Link with the host driver: linking does not change codegen, and clang 14's own
# driver cannot find libSystem in a modern SDK.
xcrun clang -dynamiclib -arch x86_64 -mmacosx-version-min=10.13 \
    -install_name liblua51.dylib "$WORK"/*.o -o "$OUT"

echo "[lua51] wrote $OUT ($(stat -f%z "$OUT") bytes)"
echo "[lua51] verify: the in-engine run must resolve every export with no order"
echo "        violations (FunctionRelocation.log: 'scan_by_short_body: ... -> ...')"
