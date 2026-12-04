# External pack fixture

`modinfo.lua` describes the DST mod. `plugin.json` declares its Lua plugin entry.
The game runs `modmain.lua` in the standard mod environment. After DST loads the
mod batch, the plugin host runs `plugin_main.lua` with the owner Mod API and the
shared bridge in `ctx`.
