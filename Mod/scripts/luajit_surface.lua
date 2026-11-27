-- The LuaJIT surface of one VM state: the hide and inject halves.
--
-- hide: before the first game mod runs, the shared surface loses what only LuaJIT has:
--   GLOBAL.jit, debug.upvalueid/upvaluejoin, table.new/table.clear, string.buffer, the
--   extension entries in package.loaded/preload and the loadlib openers that would put them
--   back. GLOBAL keeps its own package table identity and DST's `bit` (the engine uses it);
--   every ordinary mod env gets private stock copies of debug/table/string plus the safe
--   package and the stock require. Nothing on that side can reach the captured modules.
-- inject: a mod that declares `modinfo.luajit_compatible` (and this mod's own faces) gets a
--   per-env grant: private containers pointing at the same function objects, the real
--   package overlay, and the private jit.* loader. The installing mod also sees the real
--   registry; our own faces (grant_plugin_view) see a view whose writes land in the real
--   GLOBAL. `GLOBAL` is the one granted surface; `_G` is not written into any env (a stock mod
--   env does not define it, and relying on it would be guessing the engine's semantics).
--
-- No module above this one owns a per-mod dump policy: `declares_compat` is the only grant
-- rule and `register_env` is the one place that decides grant vs scrub. All grants instantiate
-- one capability template (Surface:capabilities) through the LAYERS masks below. A mod env
-- attaches one `GLOBAL` proxy beside its own fields; a face (our Lua plugin surfaces) IS that
-- proxy, so `GLOBAL` resolves to the face itself -- one forwarding layer either way.
--
-- Chunk env: the mod env (loaded through modrequire), so privileged APIs come from the api
-- table the caller built; only `type` and the string/table methods are read from the chunk env.

local function is_valid_modname(name)
	if type(name) ~= "string" or name == "" then
		return false
	end
	if name == "." or name == ".." then
		return false
	end
	if name:find("/", 1, true) or name:find("\\", 1, true) then
		return false
	end
	if name:find("\0", 1, true) or name:find("\r", 1, true) or name:find("\n", 1, true) then
		return false
	end
	return true
end

-- Module names that exist only in LuaJIT. Masked for mod callers; engine/tools keep
-- the real loader. `bit` is a LuaJIT library too: the reference PUC 5.1 VM does not load it
-- (src/lua51/src/linit.c), so it is part of the same grant.
local function is_luajit_module(name)
	if type(name) ~= "string" then
		return false
	end
	if name == "ffi" or name == "bit" or name == "jit" or name:sub(1, 4) == "jit." then
		return true
	end
	return name == "table.new" or name == "table.clear" or name == "string.buffer"
		or name == "memprof"
end

-- package.loadlib init names that either return a LuaJIT extension or repopulate its preload
-- entries (luaopen_table/string/debug are stock but reinstall table.new/clear, string.buffer and
-- upvalueid/upvaluejoin into the shared registry).
local function is_extension_opener(name)
	if type(name) ~= "string" or name:sub(1, 8) ~= "luaopen_" then
		return false
	end
	return name == "luaopen_ffi" or name == "luaopen_bit" or name == "luaopen_jit"
		or name == "luaopen_memprof" or name == "luaopen_string_buffer"
		or name == "luaopen_string" or name == "luaopen_table" or name == "luaopen_debug"
		or name:sub(1, 12) == "luaopen_jit_"
end
local Surface = {}
Surface.__index = Surface

-- Capability layers. Every consumer instantiates the single descriptor
-- Surface:capabilities() returns; these masks decide what reaches its env:
--   declared  - the LuaJIT surface only (a mod that declares `luajit_compatible`)
--   installer - the same surface plus the real registry and the injector tables, attached to
--               a mod env (this mod's own env)
--   plugin    - the same grants in the face shape (the face is the proxy; our own Lua faces)
-- A stock PUC state has no LuaJIT surface: installer/plugin then receive only the injector slice.
-- Ordinary mods take scrub_env: a stock base, not a trimmed copy of the full surface.
local LAYERS = {
	declared = { registry = false, injector = false },
	installer = { registry = true, injector = true },
	plugin = { registry = true, injector = true },
}

-- api: the privileged-API table the caller built from the real GLOBAL.
-- opts: global, modname, modenv (the installing mod env), private_root, real_registry.
function Surface.new(api, opts)
	local self = api.setmetatable({
		api = api,
		global = opts.global,
		root = opts.private_root,
		registry = opts.real_registry,
		installer_env = opts.modenv,
		installing_modname = opts.modname,
		modules = {},
		loaders = {},
		envs = {},
		roots = {},
		env_owner = api.setmetatable({}, { __mode = "k" }),
		compat = api.setmetatable({}, { __mode = "k" }),
		own_functions = api.setmetatable({}, { __mode = "k" }),
		real_require = opts.global.require,
		kleiloadlua = opts.global.kleiloadlua,
		-- The private root already holds both injector tables (native hand-off); the layers
		-- below hand them out, so nothing reads them lazily from GLOBAL.
		injector = api.rawget(opts.private_root, "GameInjector"),
		game_lua_injector = api.rawget(opts.private_root, "GameLuaInjector"),
		-- rawget: GLOBAL carries scripts/strict.lua's metatable, whose __declared set never
		-- lists a VM-installed `jit` (a stock PUC state has no such global at all), so a plain
		-- read is a strict violation instead of a nil.
		has_luajit = api.type(api.rawget(opts.global, "jit")) == "table",
	}, Surface)
	-- Frames of this module and of the blacklist module are never attribution candidates.
	for _, value in api.pairs(Surface) do
		if api.type(value) == "function" then
			self.own_functions[value] = true
		end
	end
	-- The installing mod's scripts/jit/*.lua directory is the first place a compatible mod's
	-- private jit.* loader looks (this module ships them); a caller's own MODROOT is second.
	local ok_root, installer_root = api.pcall(function()
		return self.installer_env.MODROOT
	end)
	if ok_root and api.type(installer_root) == "string" and installer_root ~= "" then
		self.installer_modroot = installer_root
	end
	return self
end

function Surface:mark_own(func)
	if self.api.type(func) == "function" then
		self.own_functions[func] = true
	end
end

function Surface:is_own(func)
	return self.own_functions[func] == true
end

function Surface:owner_of(env)
	local owner = self.env_owner[env]
	if self.api.type(owner) == "string" then
		return owner
	end
	return nil
end

-- Shallow copy of a family table (jit/bit/ffi/debug/table/string and the jit submodules).
-- Functions and the VM state behind them stay shared by reference; the metatable stays the
-- original one, so a copy is interchangeable with stock.
function Surface:copy_family(source)
	local api = self.api
	local copy = {}
	for key, value in api.pairs(source) do
		copy[key] = value
	end
	return api.setmetatable(copy, api.getmetatable(source))
end

-- The env's own copy for an extension module name, or nil when this build does not ship it.
function Surface:extension_value(name, state)
	local copies = state.copies
	if name == "jit" then return copies.jit end
	if name == "bit" then return copies.bit end
	if name == "ffi" then return copies.ffi end
	if name == "table.new" then return copies["table.new"] end
	if name == "table.clear" then return copies["table.clear"] end
	if name == "string.buffer" then return copies["string.buffer"] end
	if name == "jit.opt" or name == "jit.util" or name == "jit.profile" then
		return copies[name]
	end
	if name == "memprof" then return copies.memprof end
	return nil
end

-- The one capability descriptor every layer instantiates from: the captured extension
-- modules, the package overlay built at the shared-surface step, the real registry and the
-- private-root injector tables. References only; grant still copies families and builds a
-- per-env proxy. Cached so it is built once, at the end of prepare_shared.
function Surface:capabilities()
	if self.capability == nil then
		self.capability = {
			modules = self.modules,
			package = self.real_package or self.safe_package or self.global.package,
			registry = self.registry,
			injector = self.injector,
			game_lua_injector = self.game_lua_injector,
		}
	end
	return self.capability
end

-- The injector slice is VM-independent (a stock PUC state still runs the Lua faces), so it is
-- installed by itself when there is no LuaJIT surface to hand out. Mod envs receive it as raw
-- fields; a face (see grant_face) answers it from view_fields instead.
function Surface:grant_injector(env, layer, cap)
	if not layer.injector then
		return
	end
	local api = self.api
	if cap.injector ~= nil then
		api.rawset(env, "GameInjector", cap.injector)
	end
	if cap.game_lua_injector ~= nil then
		api.rawset(env, "GameLuaInjector", cap.game_lua_injector)
	end
end

-- Per-env containers: private family copies (same function objects, own tables), the `luajit`
-- container and the package overlay. Shared by both attachment shapes below.
function Surface:build_containers(layer, cap)
	local api = self.api
	local copies = {}
	for _, name in api.pairs({"jit", "bit", "ffi", "debug", "table", "string"}) do
		local source = cap.modules[name]
		if api.type(source) == "table" then
			copies[name] = self:copy_family(source)
		end
	end
	if copies.jit then
		for _, sub in api.pairs({"jit.opt", "jit.util", "jit.profile"}) do
			if api.type(cap.modules[sub]) == "table" then
				copies[sub] = self:copy_family(cap.modules[sub])
				copies.jit[sub:sub(5)] = copies[sub]
			end
		end
	end
	if api.type(cap.modules.memprof) == "table" then
		copies.memprof = self:copy_family(cap.modules.memprof)
	end
	if copies.debug then
		copies.debug.upvalueid = cap.modules.upvalueid
		copies.debug.upvaluejoin = cap.modules.upvaluejoin
	end
	-- Require-only extension modules: their values are also fields of the family copy, so
	-- `luajit.table.new` and `require("table.new")` are the same function.
	for _, name in api.pairs({"table.new", "table.clear", "string.buffer"}) do
		local module = cap.modules[name]
		if module ~= nil then
			copies[name] = api.type(module) == "table" and self:copy_family(module) or module
		end
	end
	if copies.table then
		copies.table.new = copies["table.new"]
		copies.table.clear = copies["table.clear"]
	end
	if copies.string then
		copies.string.buffer = copies["string.buffer"]
	end

	local luajit = {}
	for _, name in api.pairs({"jit", "bit", "ffi", "debug", "table", "string"}) do
		luajit[name] = copies[name]
	end
	if layer.registry then
		-- Only this mod reads/writes the real registry (the engine's own table, not the
		-- filtered getregistry snapshot other mods see).
		luajit.registry = cap.registry
	end

	local loaded = {}
	local preload = {}
	for _, name in api.pairs({"jit", "bit", "ffi", "table.new", "table.clear",
		"string.buffer", "memprof", "jit.opt", "jit.util", "jit.profile"}) do
		local value = self:extension_value(name, { copies = copies })
		if value ~= nil then
			loaded[name] = value
		end
	end
	local package_copy = cap.package
	if api.type(package_copy) == "table" then
		if api.type(package_copy.loaded) == "table" then
			api.setmetatable(loaded, { __index = package_copy.loaded })
		end
		if api.type(package_copy.preload) == "table" then
			api.setmetatable(preload, { __index = package_copy.preload })
		end
	end
	return {
		copies = copies,
		luajit = luajit,
		package = package_copy,
		loaded = loaded,
		loading = {},
	}
end

-- One forwarding table (the proxy). `target` lets a face be that table itself; a mod env
-- leaves it out and receives the proxy as `env.GLOBAL`. Writes follow scripts/strict.lua's
-- caller rule; reads answer view-owned names first (raw accessors, injector tables), then
-- `"GLOBAL"` returns the view itself, then the real GLOBAL.
function Surface:build_view(state, layer, cap, target)
	local api = self.api
	local view_fields = {}
	-- Ownership is separate from the value: a view-owned name stays local even after a raw
	-- write of nil, so a later raw write cannot fall through and clobber the engine's object.
	local view_owned = {}
	local rawget_view, rawset_view
	target = target or {}
	local function occupy(key, value)
		api.rawset(view_owned, key, true)
		api.rawset(view_fields, key, value)
	end
	api.setmetatable(target, {
		__index = function(_, key)
			if api.rawget(view_owned, key) then
				return api.rawget(view_fields, key)
			end
			if key == "GLOBAL" then
				return target
			end
			return self.global[key]
		end,
		__newindex = function(_, key, value)
			local mt = api.getmetatable(self.global)
			local declared = api.type(mt) == "table" and api.rawget(mt, "__declared") or nil
			if api.type(declared) == "table" and api.rawget(self.global, "__STRICT") ~= false
				and not api.rawget(declared, key) then
				local info = api.getinfo(2, "S")
				local what = info ~= nil and api.rawget(info, "what") or "C"
				if what ~= "main" and what ~= "C" then
					api.error("assign to undeclared variable '" .. api.tostring(key) .. "'", 2)
				end
				api.rawset(declared, key, true)
			end
			self.global[key] = value
		end,
	})
	for _, name in api.pairs({"jit", "bit", "ffi", "debug", "table", "string"}) do
		if state.copies[name] ~= nil then
			api.rawset(target, name, state.copies[name])
		end
	end
	api.rawset(target, "package", state.package)

	-- rawget/rawset have no metamethods, so the real functions a granted env resolves would
	-- read and write the proxy's own raw table: `rawget(GLOBAL, "TheWorld")` came back nil and
	-- `rawset(GLOBAL, "x", v)` never reached the game table. This env gets wrappers for the one
	-- GLOBAL view it owns: a view field answers first, then a key the proxy stores raw (the
	-- extension copies, package), every other key is raw access to the real GLOBAL -- same
	-- split as the metatable path above, still without metamethods. Other tables stay stock.
	rawget_view = function(t, key)
		if t == target then
			if api.rawget(view_owned, key) then
				return api.rawget(view_fields, key)
			end
			if api.rawget(target, key) == nil then
				return api.rawget(self.global, key)
			end
		end
		return api.rawget(t, key)
	end
	rawset_view = function(t, key, value)
		local write_target = t
		if t == target then
			-- View fields belong to this env: replacing (or clearing) one changes this GLOBAL
			-- only, and ownership survives a nil value.
			if api.rawget(view_owned, key) then
				api.rawset(view_fields, key, value)
				return t
			end
			if api.rawget(target, key) == nil then
				write_target = self.global
			end
		end
		api.rawset(write_target, key, value)
		-- rawset returns the table it was given, never the real GLOBAL it forwarded to.
		return t
	end
	occupy("rawget", rawget_view)
	occupy("rawset", rawset_view)
	if layer.injector then
		occupy("GameInjector", cap.injector)
		occupy("GameLuaInjector", cap.game_lua_injector)
	end
	self.own_functions[rawget_view] = true
	self.own_functions[rawset_view] = true
	return target, view_fields, view_owned
end

function Surface:build_require(env, state)
	local function require_wrapper(name, ...)
		local module = self:require_extension(name, state)
		if module ~= nil then
			return module
		end
		if is_luajit_module(name) then
			return self:require_lua_extension(name, env, state)
		end
		return self.real_require(name, ...)
	end
	self.own_functions[require_wrapper] = true
	return require_wrapper
end

-- Mod env shape: the env keeps its own fields (MODROOT, modinfo, Add*PostInit, ...); GLOBAL is
-- the proxy table built above.
function Surface:grant(env, layer)
	layer = layer or LAYERS.declared
	local api = self.api
	local cap = self:capabilities()
	if not self.has_luajit then
		-- No LuaJIT surface to hand out: only the VM-independent injector slice applies.
		self:grant_injector(env, layer, cap)
		return true
	end
	local state = self:build_containers(layer, cap)
	local proxy, view_fields = self:build_view(state, layer, cap)
	state.proxy = proxy
	self.compat[env] = state
	local require_wrapper = self:build_require(env, state)

	api.rawset(env, "luajit", state.luajit)
	api.rawset(env, "GLOBAL", proxy)
	for _, name in api.pairs({"jit", "bit", "ffi", "debug", "table", "string"}) do
		if state.copies[name] ~= nil then
			api.rawset(env, name, state.copies[name])
		end
	end
	api.rawset(env, "package", state.package)
	api.rawset(env, "require", require_wrapper)
	api.rawset(env, "rawget", view_fields.rawget)
	api.rawset(env, "rawset", view_fields.rawset)
	self:grant_injector(env, layer, cap)
	return true
end

-- Face shape (our own Lua faces): the returned table is the proxy itself, so a chunk runs in
-- it and `GLOBAL` resolves to the same table -- one forwarding layer, no separate view.
-- Add*PostInit stay in the thin chunk env the host builds, never on GLOBAL.
function Surface:grant_face(layer)
	layer = layer or LAYERS.plugin
	local api = self.api
	local cap = self:capabilities()
	local face = {}
	if not self.has_luajit then
		-- No LuaJIT surface, but the face is still the chunk/parent env: keep the engine
		-- fallthrough the old view had (a table-based __newindex preserves strict attribution).
		self:grant_injector(face, layer, cap)
		api.setmetatable(face, {
			__index = self.global,
			__newindex = self.global,
		})
		return face
	end
	local state = self:build_containers(layer, cap)
	local _, view_fields, view_owned = self:build_view(state, layer, cap, face)
	state.proxy = face
	-- View-owned names are served by __index: a plain read, a wrapped raw read and a raw write
	-- all see the same storage, while `pairs(GLOBAL)` only lists the family copies and package.
	api.rawset(view_owned, "luajit", true)
	api.rawset(view_fields, "luajit", state.luajit)
	api.rawset(view_owned, "require", true)
	api.rawset(view_fields, "require", self:build_require(face, state))
	return face
end

-- The authorised view our own Lua faces run in (Mod/plugins/*, plugin packages and the
-- scripts loaded next to them). Same grant as the installing mod, plus the two injector
-- tables: plain names resolve to the granted surface (jit/ffi/.../GameInjector), `GLOBAL` is the
-- proxy whose reads and writes reach the real GLOBAL, and `_G` is not defined here (it resolves
-- to the real GLOBAL through the fallthrough, exactly like every other engine name). Built once
-- per state.
function Surface:grant_plugin_view()
	if self.plugin_view ~= nil then
		return self.plugin_view
	end
	-- The face is the proxy itself (one forwarding layer); the host's thin chunk env adds
	-- MODROOT/modimport/Add*PostInit, which therefore never appear on GLOBAL.
	local face = self:grant_face(LAYERS.plugin)
	self.plugin_view = face
	return face
end

-- Ordinary mods keep the stock PUC surface: copies of the whitelisted libraries with every
-- LuaJIT-only entry removed, and a require that answers extension names with the stock
-- "module not found" error. No loader can reach root.modules from here.
function Surface:scrub_env(env)
	local api = self.api
	local function env_field(name)
		local value = api.rawget(env, name)
		if value == nil then
			local ok, indexed = api.pcall(function()
				return env[name]
			end)
			if ok then
				value = indexed
			end
		end
		return value
	end
	local function masked_copy(source, nil_keys)
		if api.type(source) ~= "table" then
			return nil
		end
		local result = {}
		for key, value in api.pairs(source) do
			result[key] = value
		end
		for _, key in api.pairs(nil_keys) do
			result[key] = nil
		end
		return result
	end
	local debug_copy = masked_copy(env_field("debug") or self.global.debug,
		{"upvalueid", "upvaluejoin"})
	if debug_copy then
		api.rawset(env, "debug", debug_copy)
	end
	local table_copy = masked_copy(env_field("table") or self.global.table, {"new", "clear"})
	if table_copy then
		api.rawset(env, "table", table_copy)
	end
	local string_copy = api.rawget(env, "string")
	if api.type(string_copy) == "table" then
		api.rawset(string_copy, "buffer", nil)
	end
	local env_package = env_field("package")
	if api.type(env_package) == "table" then
		api.rawset(env, "package", self.safe_package or env_package)
	end
	local env_require = api.rawget(env, "require")
	if api.type(env_require) ~= "function" then
		local ok, indexed = api.pcall(function()
			return env.require
		end)
		if ok then
			env_require = indexed
		end
	end
	if api.type(env_require) == "function" then
		api.rawset(env, "require", self.safe_require or env_require)
	end
	return true
end

function Surface:require_extension(name, state)
	return self:extension_value(name, state)
end

-- LuaJIT's own jit/*.lua modules (jit.bc, jit.v, jit.dis_*) do not exist as C modules. They
-- load through this env's private cache: this mod's scripts/jit first, then the loaders saved
-- at install, always into the calling mod's authorised env. Nothing is written to the shared
-- package.loaded/preload.
function Surface:require_lua_extension(name, env, state)
	local api = self.api
	local loaded = state.loaded
	local loading = state.loading
	if loaded[name] ~= nil then
		if loaded[name] == loading then
			api.error("loop or previous error loading module '" .. name .. "'", 2)
		end
		return loaded[name]
	end
	loaded[name] = loading
	local ok, result = api.pcall(self.load_lua_extension, self, name, env)
	if not ok then
		loaded[name] = nil
		api.error(result, 0)
	end
	if result == nil then
		result = true
	end
	loaded[name] = result
	if api.type(self.real_package) == "table" and api.type(self.real_package.loaded) == "table" then
		api.rawset(self.real_package.loaded, name, result)
	end
	return result
end

function Surface:load_lua_extension(name, env)
	local api = self.api
	local searched = {}
	local roots = {}
	if api.type(self.installer_modroot) == "string" and self.installer_modroot ~= "" then
		roots[#roots + 1] = self.installer_modroot
	end
	local modroot = api.rawget(env, "MODROOT")
	if api.type(modroot) ~= "string" or modroot == "" then
		local ok, value = api.pcall(function()
			return env.MODROOT
		end)
		if ok then
			modroot = value
		end
	end
	if api.type(modroot) == "string" and modroot ~= "" and modroot ~= self.installer_modroot then
		roots[#roots + 1] = modroot
	end
	for _, root in api.pairs(roots) do
		local filepath = root .. "scripts/" .. name:gsub("%.", "/") .. ".lua"
		local chunk = self.kleiloadlua(filepath)
		if api.type(chunk) == "function" then
			api.setfenv(chunk, env)
			return chunk(name)
		end
		if api.type(chunk) == "string" then
			searched[#searched + 1] = "\n\tno file '" .. filepath .. "'"
		end
	end
	for index = 1, #self.loaders do
		local ok, result = api.pcall(self.loaders[index], name)
		if ok then
			if api.type(result) == "function" then
				local set_ok, set_err = api.pcall(api.setfenv, result, env)
				if not set_ok then
					api.error("module '" .. name .. "': loader returned a C function ("
						.. api.tostring(set_err) .. ")", 2)
				end
				return result(name)
			elseif api.type(result) == "string" then
				searched[#searched + 1] = result
			end
		end
	end
	api.error("module '" .. name .. "' not found:" .. api.concat(searched), 2)
end

function Surface:remember_root(modname, env)
	local api = self.api
	local ok, root = api.pcall(function()
		return env.MODROOT
	end)
	if ok and api.type(root) == "string" and root ~= "" then
		local norm = root:gsub("\\", "/")
		if norm:sub(-1) ~= "/" then
			norm = norm .. "/"
		end
		self.roots[norm] = modname
	end
end

-- The declaration is the only grant: `modinfo.luajit_compatible == true` or a table. A mod
-- name substring, the caller stack or EnabledJIT/HideGlobalJIT never grants access.
function Surface:declares_compat(env)
	local api = self.api
	local info = api.rawget(env, "modinfo")
	if api.type(info) ~= "table" then
		local ok, value = api.pcall(function()
			return env.modinfo
		end)
		if ok then
			info = value
		end
	end
	if api.type(info) ~= "table" then
		return false
	end
	local flag = api.rawget(info, "luajit_compatible")
	if flag == nil then
		local ok, value = api.pcall(function()
			return info.luajit_compatible
		end)
		if ok then
			flag = value
		end
	end
	return flag == true or api.type(flag) == "table"
end

-- Registers a mod env. Attribution (frames + MODROOT prefix) is recorded for every mod;
-- then the env either gets the LuaJIT access environment (a mod that declared
-- `modinfo.luajit_compatible`) or the stock surface scrub (everyone else). This runs from the
-- one InitializeModMain hook, before the engine executes the mod's own modmain.
function Surface:register_env(modname, env)
	if not is_valid_modname(modname) or self.api.type(env) ~= "table" then
		return false
	end
	self.env_owner[env] = modname
	self.envs[modname] = env
	self:remember_root(modname, env)
	if self.compat[env] ~= nil then
		return true
	end
	if modname == self.installing_modname then
		-- This mod's own env is where the installer lives: the full capability set (LuaJIT
		-- surface, real registry, injector tables).
		return self:grant(env, LAYERS.installer)
	end
	if self:declares_compat(env) then
		-- Same surface without the injector tables (and without the registry).
		return self:grant(env, LAYERS.declared)
	end
	if not self.has_luajit then
		-- The classic VM has nothing to scrub for an ordinary mod.
		return true
	end
	return self:scrub_env(env)
end

-- The authorised local env of a registered mod (discovery hands it to that mod's external
-- packages as their parent; it never goes through a plugin context).
function Surface:mod_env(modname)
	if not is_valid_modname(modname) then
		return nil
	end
	return self.envs[modname]
end

-- Maps a game path (or a debug source) to a mod folder name. Only the exact
-- "../mods/<name>/..." layout and registered MODROOT prefixes count, so a path
-- that merely mentions "mods" is not guessed at. Returns name, remainder.
function Surface:locate(path)
	if self.api.type(path) ~= "string" then
		return nil, nil
	end
	local norm = path:gsub("\\", "/")
	if norm:sub(1, 1) == "@" then
		norm = norm:sub(2)
	end
	local root_prefix = "../mods/"
	if norm:sub(1, #root_prefix) == root_prefix then
		local rest = norm:sub(#root_prefix + 1)
		local slash = rest:find("/", 1, true)
		if slash then
			local name = rest:sub(1, slash - 1)
			if is_valid_modname(name) then
				return name, rest:sub(slash + 1)
			end
		end
		return nil, nil
	end
	local best_name, best_len
	for root, name in self.api.pairs(self.roots) do
		if #norm >= #root and norm:sub(1, #root) == root then
			if not best_len or #root > best_len then
				best_name, best_len = name, #root
			end
		end
	end
	if best_name then
		return best_name, norm:sub(best_len + 1)
	end
	return nil, nil
end

-- Capture the extension surface before the first scrub. C submodules load only when this
-- build already exposes them (loaded or preload): a missing module means this VM does not
-- ship it, and an existing one that fails to load is an initialization error. Lua jit.*
-- modules are loaded lazily per compatible env (require_lua_extension).
function Surface:capture()
	local api = self.api
	if self.has_luajit then
		self.modules.jit = self.global.jit
		self.modules.bit = self.global.bit
		-- require's C implementation uses the package table in its own environment, which is
		-- not necessarily the current GLOBAL.package (the engine may have replaced the field).
		local package_table = self.global.package
		local injector = self.installer_env and api.rawget(self.installer_env, "GameInjector")
		if api.type(injector) ~= "table" then
			injector = self.global.GameInjector
		end
		local get_env = api.type(injector) == "table"
			and api.rawget(injector, "GetFunctionEnvironment") or nil
		if api.type(get_env) == "function" then
			local ok_env, require_env = api.pcall(get_env, self.real_require)
			if ok_env and api.type(require_env) == "table" then
				package_table = require_env
			end
		end
		self.source_package = package_table
		local function available(name)
			if api.type(package_table) ~= "table" then
				return false
			end
			for _, map_name in api.pairs({"loaded", "preload"}) do
				local map = package_table[map_name]
				if api.type(map) == "table" and map[name] ~= nil then
					return true
				end
			end
			return false
		end
		-- table.new / table.clear / string.buffer are require-only modules in LuaJIT (they are
		-- not fields of the libraries), so they are captured through the loader like ffi.
		for _, name in api.pairs({"ffi", "memprof", "jit.opt", "jit.util", "jit.profile",
			"table.new", "table.clear", "string.buffer"}) do
			if api.type(self.real_require) == "function" and available(name) then
				local ok, module = api.pcall(self.real_require, name)
				if not ok then
					self.api.error("[luajit] Cannot initialize the surface: cannot load " .. name
						.. ": " .. api.tostring(module))
				end
				if module ~= nil then
					self.modules[name] = module
				end
			end
		end
		local debug_table = api.rawget(self.global, "debug")
		if api.type(debug_table) == "table" then
			self.modules.debug = debug_table
			self.modules.upvalueid = api.rawget(debug_table, "upvalueid")
			self.modules.upvaluejoin = api.rawget(debug_table, "upvaluejoin")
		end
		local table_table = api.rawget(self.global, "table")
		if api.type(table_table) == "table" then
			self.modules.table = table_table
		end
		local string_table = api.rawget(self.global, "string")
		if api.type(string_table) == "table" then
			self.modules.string = string_table
		end
		local loaders = {}
		if api.type(package_table) == "table" and api.type(package_table.loaders) == "table" then
			for index = 1, #package_table.loaders do
				loaders[index] = package_table.loaders[index]
			end
		end
		self.loaders = loaders
		api.rawset(self.root, "modules", self.modules)
	end
end

-- Build the two package views and scrub the shared surface. Runs once, after capture and
-- after the VM policy is published. `safe_package` is what ordinary mod envs see;
-- `real_package` is the overlay a declared mod sees. The stock package table keeps its
-- loaded=registry._LOADED identity and its loader array (the game appends its own loader
-- later), so only the extension entries and loadlib are replaced there.
function Surface:prepare_shared()
	-- Build the two package views:
	--   safe_package: a separate table for ordinary mod envs. Its loaded/preload are the
	--     scrubbed shared tables, and path/cpath/loaders forward to the stock package that
	--     require actually uses (so game loaders inserted later stay visible).
	--   real_package: a separate view for declared mods. Its loaded is an overlay
	--     (extension entries on top of the safe base); preload/loaders/loadlib match safe.
	-- The stock package table itself keeps its loaded=registry._LOADED identity, its real
	-- loader array and its path; only extension entries and loadlib are replaced.
	local api = self.api
	if self.has_luajit then
		local package_table = self.source_package or self.global.package
		local safe_loaded = api.rawget(package_table, "loaded")
		if api.type(safe_loaded) ~= "table" then
			safe_loaded = {}
		end
		for key in api.pairs(safe_loaded) do
			if is_luajit_module(key) then
				api.rawset(safe_loaded, key, nil)
			end
		end
		local safe_preload = {}
		if api.type(api.rawget(package_table, "preload")) == "table" then
			for name, value in api.pairs(package_table.preload) do
				if not is_luajit_module(name) then
					safe_preload[name] = value
				end
			end
		end
		local real_loaded = api.setmetatable({}, { __index = safe_loaded })
		for name, value in api.pairs(self.modules) do
			if is_luajit_module(name) and value ~= nil then
				api.rawset(real_loaded, name, value)
			end
		end

		local safe_loaders = package_table.loaders
		local real_loadlib = api.rawget(package_table, "loadlib")
		local function safe_loadlib(path, init)
			if is_extension_opener(init) then
				return nil, "LuaJIT extension libraries are disabled in this package"
			end
			if api.type(real_loadlib) ~= "function" then
				return nil, "package.loadlib is unavailable"
			end
			return real_loadlib(path, init)
		end

		-- The stock require closure keeps its original package table and environment. That
		-- table keeps its loaded=registry._LOADED identity and its loader array (the game adds
		-- its custom loader after this mod), so only the extension entries and loadlib are
		-- touched. A separate real view is for declared mods; both are new tables so the
		-- loader/package identities the game mutates stay intact.
		api.rawset(package_table, "preload", safe_preload)
		api.rawset(package_table, "loadlib", safe_loadlib)
		local function forward_path(path)
			if api.type(path) ~= "string" then
				return path
			end
			if not path:find("scripts/?.lua", 1, true) then
				path = path .. ";scripts/?.lua"
			end
			if not path:find("scriptlibs/?.lua", 1, true) then
				path = path .. ";scriptlibs/?.lua"
			end
			return path
		end
		api.rawset(package_table, "path", forward_path(api.rawget(package_table, "path")))

		local safe_package = {}
		safe_package.loaded = safe_loaded
		safe_package.preload = safe_preload
		safe_package.loaders = safe_loaders
		safe_package.loadlib = safe_loadlib
		api.setmetatable(safe_package, {
			__index = package_table,
			__newindex = function(_, key, value)
				api.rawset(package_table, key, value)
			end,
		})

		local real_package = {
			loaded = real_loaded,
			preload = safe_preload,
			loaders = safe_loaders,
			loadlib = safe_loadlib,
		}
		api.setmetatable(real_package, { __index = safe_package })

		self.safe_package = safe_package
		self.real_package = real_package
		-- GLOBAL keeps the stock package identity (its loaded/preload/loadlib are already the
		-- scrubbed-safe ones); ordinary mod envs get the separate safe_package view.
		api.rawset(self.global, "package", package_table)

		-- registry._LOADED is the table stock require consults; it must be the safe base.
		api.rawset(self.registry, "_LOADED", safe_loaded)
		api.rawset(self.registry, "_PRELOAD", safe_preload)
		for _, key in api.pairs({"_LOADED", "_PRELOAD"}) do
			local map = api.rawget(self.registry, key)
			if api.type(map) == "table" then
				for name in api.pairs(map) do
					if is_luajit_module(name) then
						api.rawset(map, name, nil)
					end
				end
			end
		end

		-- Leave the stock require object and its real package environment untouched. The real
		-- package already has the extension-free preload/loadlib and the safe registry loaded
		-- table, so `require("jit")` fails naturally while the game's path/custom loaders
		-- (which are installed after this mod) keep working. Plain envs get that same require.
		self.safe_require = self.real_require

		api.rawset(self.global, "jit", nil)
		-- DST's own scripts use the global `bit` library (e.g. scrapbookpartitions), so the
		-- engine surface keeps it; only jit/ffi/upvalueid/table.new/string.buffer are masked.
		if api.type(self.global.debug) == "table" then
			api.rawset(self.global.debug, "upvalueid", nil)
			api.rawset(self.global.debug, "upvaluejoin", nil)
		end
		if api.type(self.global.table) == "table" then
			api.rawset(self.global.table, "new", nil)
			api.rawset(self.global.table, "clear", nil)
		end
		if api.type(self.global.string) == "table" then
			api.rawset(self.global.string, "buffer", nil)
		end
	end
	-- One capability descriptor for every layer (declared / installer / plugin); it is built
	-- here, after the shared tables are scrubbed, so grant() never re-derives it.
	self:capabilities()
end

return {
	new = Surface.new,
	Surface = Surface,
	is_valid_modname = is_valid_modname,
}

