# Linux x86 binary provenance

The 32-bit Linux x86 port adds two ELF shared libraries to the tree. All other
changes are source, CMake, JSON, shell, documentation, or test files.

| Path | Size | SHA-256 | Git blob | Origin |
| --- | ---: | --- | --- | --- |
| `Mod/deps/linux-x86/liblua51.so` | 241,484 bytes | `5e579b0e322cadafd568e536dfa142f870feb14b80352c941ade1fd52d9a08b7` | `f18c36da4bacfd7d8b0af4545193ccfe42134616` | Locally rebuilt from in-tree `src/lua51/src` sources; recipe below |
| `3rd/steam/redistributable_bin/linux32/libsteam_api.so` | 420,954 bytes | `27467bd1649d6e438acc5d4a9d9f38aaf0033071742bf9d07519c59fb20ee05c` | `ece5e3bcb720a1796934d5415e7756f1a8287876` | Valve Steamworks SDK Linux x86 redistributable binary; not built from this repository |

## `Mod/deps/linux-x86/liblua51.so`

This is the 32-bit Lua 5.1.4 DST training/VM library used by the x86
signature-training and packaging paths (`DS_LUA51_TRAINING_LIBRARY` in
`CMakeLists.txt`). It is built from the in-tree
`src/lua51/src` tree, not from an external prebuilt package.

### Build recipe

`src/lua51/build_lua51_x86.sh` is the complete plaintext recipe:

- Compiler: `gcc-9` from Ubuntu 20.04 (`9.4.0-1ubuntu1~20.04.2`), which matches
  the `.comment` section of the repository's 64-bit Linux Lua library and the
  GCC 9.4 toolchain used for the DST Linux binaries.
- Sources: the 29 VM/library `.c` files listed by `CORE_O` + `LIB_O` in
  `src/lua51/src/Makefile` (`lua.c`, `luac.c`, `new.c`, and `print.c` are
  excluded front ends/utilities), compiled in alphabetical filename order.
- Compile flags:

  ```text
  -m32 -O2 -fPIC -fno-strict-aliasing -fstack-protector-strong
  -DDST -DLUA_USE_LINUX -msse2 -mfpmath=sse -U__SSE2__
  ```

  `-U__SSE2__` is intentional: `src/lua51/src/luaconf.h` uses it to gate the
  i386 fast `lua_Number`/`lua_Integer` conversion macro, so it must match the
  target DST build.
- Link command:

  ```text
  gcc-9 -m32 -shared -o liblua51.so <objects> -lm -ldl
  ```

On a machine with 32-bit multilib development files installed, run:

```bash
bash src/lua51/build_lua51_x86.sh            # writes Mod/deps/linux-x86/liblua51.so
bash src/lua51/build_lua51_x86.sh /tmp/liblua51.so
```

`tools/build_lua51.py`, `src/lua51/build_lua51.sh`, and
`src/lua51/Dockerfile` only describe the 64-bit Linux and Windows Lua VM
builds; `src/lua51/build_lua51_x86.sh` adds the explicit 32-bit target.
The x86 release job in `.github/workflows/release.yaml` runs this script inside
its Ubuntu 20.04 build container before configuring CMake, and prints the
resulting SHA-256.

### Reproducibility verification

The source rebuild was verified in GitHub Actions on the fork in an
`ubuntu:20.04` container (Docker image digest
`sha256:8feb4d8ca5354def3d8fce243717141ce31e2c428701f6682bd2fafe15388214`)
with `gcc-multilib g++-multilib gcc-9-multilib binutils ca-certificates`
installed:

- Workflow run: https://github.com/bailangvvkruner/DontStarveLuaJIT2/actions/runs/53307887228
- Branch/commit: `test/lua51-provenance` at `036fe2b`
- Output artifact: `lua51-rebuilt` (artifact `18469482861`)
- The rebuilt file is byte-for-byte identical to the checked-in
  `Mod/deps/linux-x86/liblua51.so`:

  ```text
  5e579b0e322cadafd568e536dfa142f870feb14b80352c941ade1fd52d9a08b7  liblua51-rebuilt.so
  5e579b0e322cadafd568e536dfa142f870feb14b80352c941ade1fd52d9a08b7  Mod/deps/linux-x86/liblua51.so
  ```

### ELF properties

- ELF32 little-endian `ET_DYN`, `EM_386`, GNU build-id
  `7ee6483b3fa60237f65772193b2044d328c65fc7`
- `.comment`: `GCC: (Ubuntu 9.4.0-1ubuntu1~20.04.2) 9.4.0`
- `DT_NEEDED`: `libm.so.6`, `libdl.so.2`, `libc.so.6`; maximum required glibc
  symbol version is `GLIBC_2.29` (matching the Ubuntu 20.04 build environment
  and the target container constraints)
- Exports the Lua 5.1 API and DST additions (`lua_settimeslice`,
  `lua_setexecutionerror`, `lua_getexecutionerror`,
  `lua_clearexecutionerror`)
- No debug sections and no embedded local build paths

## `3rd/steam/redistributable_bin/linux32/libsteam_api.so`

This is Valve's Steamworks SDK redistributable client library for Linux x86.
It was not compiled in this repository and has no source in the repository;
only the public Steamworks headers are vendored under `3rd/steam`, matching the
existing `linux64`, macOS, and Windows redistributables already tracked in the
same directory.

`cmake/FindSteam.cmake` chooses the `linux32` directory when
`CMAKE_SIZEOF_VOID_P EQUAL 4`, and `CMakeLists.txt` calls
`find_package(Steam REQUIRED)`. The injector references the library through
its Steam integration (`src/DontStarveInjector/sdk/steam/Steam.cpp`), so the
32-bit build needs the matching 32-bit redistributable.

### ELF evidence

- ELF32 little-endian `ET_DYN`, `EM_386`, GNU build-id
  `369a00121d5469307ef34af55407892560e3b4a1`
- `.comment` contains the Steam Runtime toolchain strings:

  ```text
  GCC: (SteamRT 4.8.4-1ubuntu15~12.04+steamrt1.2+srt2) 4.8.4
  GCC: (SteamRT/Linaro 4.6.3-1ubuntu5+steamrt1.2+srt2) 4.6.3
  ```

- `DT_NEEDED`: `libdl.so.2`, `libpthread.so.0`, `ld-linux.so.2`,
  `libc.so.6`; `SONAME`: `libsteam_api.so`
- Exports standard `SteamAPI_*` / `SteamInternal_*` symbols and references the
  Steam runtime (`steamclient.so`, `steam_appid.txt`, `/steam.sh`); it contains
  no local source/build paths or source repository identifiers

The 32-bit file is the Valve redistributable from the Steamworks SDK's
`redistributable_bin/linux32/libsteam_api.so`. Its redistribution is governed
by the Steamworks SDK license; the repository's existing
`3rd/steam/redistributable_bin/linux64/libsteam_api.so` (391,056 bytes,
SteamRT GCC 9.3.1/4.6.3 `.comment`) and the Windows/macOS libraries come from the same
SDK layout.
