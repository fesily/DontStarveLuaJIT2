#!/usr/bin/env bash
# Rebuild Mod/deps/linux-x86/liblua51.so from the in-tree Lua 5.1.4 DST
# sources (src/lua51/src) with the GCC 9 toolchain and flags that match the
# 32-bit DST Linux dedicated server's code generation.
#
# Requirements: an i386-capable GCC 9.4.0 toolchain (Ubuntu 20.04
# gcc-9-multilib / gcc-9 / gcc-multilib) and 32-bit libc development files.
# Override the compiler with CC=/path/to/gcc-9.
#
# Usage (from repo root or src/lua51):
#   bash src/lua51/build_lua51_x86.sh [out.so]
#
# Default output: <repo>/Mod/deps/linux-x86/liblua51.so
# Provenance and verification details: docs/linux-x86-binary-provenance.md
set -euo pipefail

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "${script_dir}/../.." && pwd)
src_dir="${script_dir}/src"
out=${1:-"${repo_root}/Mod/deps/linux-x86/liblua51.so"}
if [[ -n "${CC:-}" ]]; then
  cc=${CC}
elif command -v gcc-9 >/dev/null 2>&1; then
  # Ubuntu 20.04's gcc-9-multilib installs gcc-9 without an unversioned gcc.
  cc=gcc-9
else
  cc=gcc
fi

# The 29 Lua 5.1 VM/library sources (Makefile CORE_O + LIB_O; excludes the
# lua.c/luac.c/new.c/print.c front ends), in the alphabetical link order used
# for the checked-in library. Object order affects the linked layout.
sources=(
  lapi.c lauxlib.c lbaselib.c lcode.c ldblib.c ldebug.c ldo.c ldump.c
  lfunc.c lgc.c linit.c liolib.c llex.c lmathlib.c lmem.c loadlib.c
  lobject.c lopcodes.c loslib.c lparser.c lstate.c lstring.c lstrlib.c
  ltable.c ltablib.c ltm.c lundump.c lvm.c lzio.c
)

# Codegen flags used for the checked-in 32-bit training library (documented
# in docs/linux-x86-binary-provenance.md). -U__SSE2__ is intentional and must
# match the target DST build: luaconf.h uses it to gate the i386 fast
# lua_Number -> lua_Integer conversion macro.
cflags=(
  -m32 -O2 -fPIC -fno-strict-aliasing -fstack-protector-strong
  -DDST -DLUA_USE_LINUX -msse2 -mfpmath=sse -U__SSE2__
)

workdir=$(mktemp -d)
trap 'rm -rf "${workdir}"' EXIT

objects=()
cd "${src_dir}"
for source in "${sources[@]}"; do
  obj="${workdir}/${source%.c}.o"
  "${cc}" "${cflags[@]}" -c "${source}" -o "${obj}"
  objects+=("${obj}")
done

mkdir -p "$(dirname -- "${out}")"
# Link with -lm -ldl in this order to match the checked-in library's
# DT_NEEDED order (libm.so.6, libdl.so.2, libc.so.6).
"${cc}" -m32 -shared -o "${out}" "${objects[@]}" -lm -ldl
echo "built ${out}"
