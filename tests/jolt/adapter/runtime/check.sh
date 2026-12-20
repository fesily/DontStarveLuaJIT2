#!/bin/bash
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../../.." && pwd)
out="$root/builds/jolt-runtime-a"
shim_dir="${SHIM_DIR:-$HOME/Mac.apk/runtime/build/bin}"
backend="${1:-$root/builds/jolt-proto-fetch/libdj_backend.dylib}"
lld="${LLD:-/opt/homebrew/opt/llvm@16/bin/ld.lld}"
mkdir -p "$out"
cd "$out"
export TMPDIR="$out"
unset DYLD_INSERT_LIBRARIES
build_elf() {
    local name=$1
    shift
    clang --target=aarch64-linux-android21 -ffreestanding -fPIC -fno-stack-protector \
        -mno-outline-atomics -O2 -Wall -Werror -I"$root/3rd/jolt_adapter/include" "$@" -c "$here/$name.c" -o "$name.o"
    "$lld" -shared -Bsymbolic -soname "$name.so" "$name.o" -o "$name.so"
}
build_elf trigger
clang -arch arm64 -Wall -Werror -Wl,-rpath,"$shim_dir" "$here/loader.c" -o loader
codesign --force --sign - --options runtime --entitlements "$here/x18.plist" loader
unset MACAPK_ALLOW_UNSAFE_X18
export MACAPK_PRELOAD_SO="$out/guest.so" MACAPK_PRELOAD_AFTER=trigger.so
args=("$shim_dir/libmacapk-bionic-shim.dylib" "$out/trigger.so")
run() {
    build_elf guest "-DDJ_BACKEND_PATH=\"$1\""
    ./loader "${args[@]}" "$1" "$2"
}
run "$out/nonexistent.dylib" missing
run "$shim_dir/libmacapk-bionic-shim.dylib" no-symbol
test "$backend" != --missing-only || exit 0
test -f "$backend" || { echo "Missing backend: $backend" >&2; exit 1; }
run "$backend" 1
./loader "${args[@]}" "$backend" 4
