-- Lua face: executed by the Lua PluginHost through pack_readfile, never by DST.
-- A harness copies this file (and scripts/) and counts executions separately from
-- modmain.lua so a double run is visible.
print("[example.external] plugin_main loaded")
