# External pack fixture

One mod directory == one plugin. The mod root is the package root.

- `modinfo.lua` — root manifest: DST engine fields plus `luajit_plugin_pack = true`
  (opt-in marker) and `plugin_id` (the plugin's only identity).
- `plugin_main.lua` — optional Lua face, executed by the Lua PluginHost only. The host
  grants `GameInjector`/`GameLuaInjector` as raw globals; the manifest's `when(ctx)` and
  `can_load(ctx)` receive the same objects as `ctx.injector`/`ctx.game_lua_injector`
  (`load(ctx)` is the host wrapper and does not pass ctx into `plugin_main.lua`). The
  runtime's own mod env and controller remain hidden.
- `modmain.lua` — optional DST entry, executed by the game exactly once.
- `plugin_<name>.<dll|so|dylib>` — optional current-platform native module; at most
  one per root, and the file name does not have to match the plugin id.
- `scripts/` — optional `modimport` root for the Lua face.

`<mod>/plugins/` is not scanned (a legacy container layout only produces one
`legacy_container_layout` warning). Harnesses generate role-specific copies:
`client_only_mod = true` for client-native tests, plus an optional real test
module. No real DLL is shipped here.
