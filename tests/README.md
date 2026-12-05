# Automated Tests

Configure and build before running the CTest presets:

```sh
cmake --preset ninja-multi-vcpkg
cmake --build --preset ninja-vcpkg-release
ctest --preset offline -j 4
ctest --preset game -j 4
```

| Preset | Subgroup label | Coverage |
| --- | --- | --- |
| `offline` | `offline_native` | Native utilities, hooks, allocator and shared-library boundaries |
| `offline` | `offline_plugins` | Plugin loading, services, configuration and sandboxed fixtures |
| `offline` | `offline_vm` | Lua VM compatibility, host-side Lua specs and variant outputs |
| `offline` | `offline_relocation` | Binary discovery and relocation against local fixtures |
| `offline` | `offline_tooling` | Source checks, packaging and harness unit tests |
| `game` | `game_signatures` | Signature checks against installed Linux or Windows game binaries |
| `game` | `game_client` | Client injection and local hosting |
| `game` | `game_server` | Dedicated server and in-game mod regressions |
| `game` | `game_lua` | Lua scripts executed through the injected DST `-e` entry point |
| `game` | `game_performance` | World generation and startup profiles |

Add `-N` to list tests or `-L '^game_server$'` to select a subgroup. Both presets
use Release by default. Pass `-C RelWithDebInfo` to select another built
configuration. For a different build directory, use `ctest --test-dir <dir> -C
<config> -LE '^game_required$'` for offline tests or `-L '^game_required$'` for
game tests. The LuaJIT submodule tests take part in `offline` with any supported
CMake version and get the `offline_vm` label with CMake 3.28 or newer.

Use `tools/update_steam_paths.py` to configure the installed game path.
Signature checks are registered when the relevant platform binaries are
available at configure time. Game launch tests report missing prerequisites
as CTest skips. Set `DS_REQUIRE_GAME=1` in the environment to fail on a skip.
Configure with `-DDS_TEST_GAME_PERFORMANCE=ON` to register the performance
profiles. Game launches share a CTest resource lock within one invocation.

Add new CTest registrations under `tests/suites` with
`ds_add_test(<subgroup> <test_name> COMMAND ...)`. Use
`ds_add_game_runtime_test` for game launch scripts to apply the shared
environment, skip status and lock.

Dedicated mod tests use `harness.executor.dedicated_executor` to prepare an
isolated cluster and stage test fixtures. Each `executor.server(...)` context
owns one launch. Subsequent launches in the same executor reuse the saves.
Read the process logs and exit code to assert the scenario. Use
`run_dedicated_case` at the script entry point to report missing prerequisites
to CTest.

Client tests use `harness.network.client_executor`. The loopback case starts
an isolated dedicated cluster and connects the client to it. The host case
starts the client with the selected local save slot. Performance tools use the
same launch and log observation helpers for their own measurements.

**Lua Executors**

Use `ds_add_standalone_lua_test` with the CMake LuaJIT or PUC Lua 5.1 target
for scripts that run without DST. Use `ds_add_game_lua_test` for scripts that
need DST's Lua globals during startup. The game backend uses the dedicated
server and selects either LuaJIT (`luajit`) or the engine's Lua 5.1 (`puc51`).
It reports script errors through CTest even if the server exits successfully.
Use the dedicated mod executor directly for tests that need a running world,
world generation, saves, or mod lifecycle callbacks.

Run the registered Lua executor cases with `ctest --preset offline -L
'^lua_executor$'` and `ctest --preset game -L '^lua_executor$'`. Both backends
accept a script directly through `python tests/run_lua.py`. Select an
interpreter with `--standalone <path>` or use `--game luajit` / `--game puc51`
with `--injector <path>` for a specific build. PUC-only builds omit the
LuaJIT matrix entries. The game entries are registered on Linux and Windows.
