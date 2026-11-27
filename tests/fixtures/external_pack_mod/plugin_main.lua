-- Lua face: executed by the runtime env hook (owner env registered), never by DST.
-- A harness copies this file (and scripts/) and counts executions separately from
-- modmain.lua so a double run is visible.
-- The host grants both injector tables to external pack faces: they are raw globals here
-- (and on the when()/can_load() ctx), while this runtime's mod env/controller stay hidden.
print("[example.external] plugin_main loaded", GameInjector, GameLuaInjector)
