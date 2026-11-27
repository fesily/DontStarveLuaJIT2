_G = GLOBAL
local modname = modname
local modinfo = modinfo
-- Assigned by the environment hand-off below, read by main() (which cannot see chunk locals
-- declared after it otherwise).
local env
local runtime

-- The one user-facing notice for "the native injector never bound its tables". Chunk-level (not
-- inside main) so the env gate below can show it after loading nothing else, and shared by
-- main's no-injector branch. A dedicated server has no front end: it only logs.
local function no_injector_locale(g, text)
	local loc = g.rawget(g, "LOC")
	local lc = loc and loc.GetLocaleCode and loc.GetLocaleCode() or nil
	return text[lc] or text.en
end

-- `is_crash` is a function: the crash marker is read only when the dialog is actually built.
-- Everything below is read through rawget from the captured GLOBAL: this closure can also run in
-- a strict environment (the worldgen state runs AddGamePostInit straight away), where a plain
-- undeclared-name read raises instead of returning nil.
local function push_no_injector_prompt(is_crash)
	local g = _G
	AddGamePostInit(function()
		local frontend = g.rawget(g, "TheFrontEnd")
		if frontend == nil then
			return
		end
		local net = g.rawget(g, "TheNet")
		local on_server = false
		g.pcall(function()
			on_server = net ~= nil and net:GetIsServer() and net:GetServerIsDedicated()
		end)
		if on_server then
			return
		end
		local migrating = g.rawget(g, "IsMigrating")
		if migrating and migrating() then
			return
		end
		local in_game = g.rawget(g, "InGamePlay")
		if in_game and in_game() then
			return
		end
		local ok, PopupDialogScreen = g.pcall(g.require, "screens/popupdialog")
		if not ok then
			return
		end
		local strings = g.rawget(g, "STRINGS")
		if type(is_crash) == "function" and is_crash() then
			frontend:PushScreen(PopupDialogScreen(strings.UI.MODSSCREEN.RESTART_TITLE, no_injector_locale(g, {
					zh = "检测luajit未成功加载,是否再次尝试?\n\n(还失败可能需要更新,请联系作者)",
					en =
					"Detected that luajit failed to load, do you want to try again?\n\n(If it fails again, it may need to be updated, please contact the author)"
				}),
				{
					{
						text = strings.UI.MAINSCREEN.RESTART,
						cb = function()
							g.TheSim:Quit()
						end
					},
					{ text = strings.UI.MAINSCREEN.OK, cb = function() frontend:PopScreen() end }
				}))
		else
			frontend:PushScreen(PopupDialogScreen(strings.UI.MAINSCREEN.MODFAILTITLE, no_injector_locale(g, {
					zh = [[当前luajit模组未成功安装,前往该模组所在的文件夹,运行install.bat]],
					en =
					"The current luajit mod has not been successfully installed, please go to the folder where the luajit mod is located, and run install.bat/.sh to execute the installation"
				}),
				{
					{ text = strings.UI.MAINSCREEN.OK, cb = function() frontend:PopScreen() end }
				}))
		end
	end)
end

local function main()
	local old_print = print
	local function print(...)
		old_print("[luajit]", ...)
	end

	local main_fenv = getfenv(1)
	local _modimport = modimport
	local function modimport(modulename)
		local saved_env = env.env
		env.env = main_fenv
		_modimport(modulename)
		env.env = saved_env
	end

	local function startWith(str, prefix)
		return str:find(prefix, 1, true) == 1
	end
	local function Version2Number(version)
		local num = 0
		string.gsub(version, "(%d+)", function(v)
			num = num * 100000 + tonumber(v)
		end)
		return num
	end


	local locale = LOC.GetLocaleCode()
	local lc = locale

	local function translate(t)
		t.zhr = t.zh
		t.zht = t.zht or t.zh
		return t[lc] or t.en
	end

	local function should_show_dig()
		if TheNet:GetIsServer() and TheNet:GetServerIsDedicated() then
			return false
		end
		if not TheFrontEnd then
			return false
		end
		if IsMigrating() then
			return false
		end
		return not InGamePlay()
	end

	-- The injector tables live in this mod's env now (bound by the native entry); the real
	-- GLOBAL no longer carries them.
	local function LoadGameInjector()
		return env and env.GameInjector or nil
	end

	-- The installing mod's env got the same authorised view as a declared mod, so `jit` (the
	-- private copy) resolves directly and the manager's module ledger stays a construction
	-- detail of that view.
	local manager = runtime and runtime.manager or nil
	local jit = env and env.jit or nil
	local hasluajit = _G.type(jit) == "table"
	local os_is_windows = _G.IsWin32()
	-- The surface's capability descriptor is the one source for the injector tables (it reads
	-- them from the private root where the native hand-off stored them); the env binding stays
	-- as the fallback for a state whose surface is absent.
	local capability = manager and manager:capabilities() or nil
	local GameInjector = capability and capability.injector or LoadGameInjector()
	local GameLuaInjector = capability and capability.game_lua_injector
		or (env and env.GameLuaInjector or nil)

	-- Release the source text the VM keeps for PUC 5.1 string.dump conversions:
	-- every text compile saves its own bytes for the whole prototype tree so a
	-- mod's string.dump can be answered with real Lua 5.1 bytecode, and by the
	-- time the simulation has run 30 s the load-time probes are long done. Single
	-- shot per world; a chunk compiled later captures its own source again.
	-- The function is captured from this mod's own authorised env (the shared
	-- jit table is already scrubbed by the time main runs).
	local puc_dump_clear = jit and jit.puc_dump_clear or nil
	if _G.type(puc_dump_clear) ~= "function" then
		print("[luajit] puc dump clear unavailable on this VM")
	else
		AddSimPostInit(function()
			local world = _G.TheWorld
			if not world or _G.type(world.DoTaskInTime) ~= "function" then
				print("[luajit] puc dump clear not scheduled: no world")
				return
			end
			world:DoTaskInTime(30, function()
				local ok, cleared = _G.pcall(puc_dump_clear)
				if ok then
					print("[luajit] puc dump source cleared: " .. tostring(cleared))
				else
					print("[luajit] puc dump clear failed: " .. tostring(cleared))
				end
			end)
		end)
	end

	local ModManagerFile = { filepath = nil, json_mode = true }
	function ModManagerFile:read_file()
		if not self.filepath then return end
		local fp = io.open(self.filepath, 'r')
		if not fp then return end
		local str = fp:read('*a')
		fp:close()
		if self.json_mode then
			local ok, result = pcall(json.decode, str)
			return ok and result or nil
		end
		return str
	end

	function ModManagerFile:clean_file()
		self:write_file(nil)
	end

	function ModManagerFile:write_file(data)
		if not self.filepath then return end
		local fp = io.open(self.filepath, 'w')
		if not fp then return end
		if data and self.json_mode then
			data = json.encode(data)
		end
		if data then
			fp:write(data)
		end

		fp:close()
	end

	local luajit_crash = setmetatable({ filepath = "unsafedata/luajit_crash.json", json_mode = false },
		{ __index = ModManagerFile })

	function luajit_crash:is_crash()
		local content = self:read_file()
		return type(content) == "string" and #content ~= 0
	end

	AddGamePostInit(function()
		luajit_crash:clean_file()
	end)


	local _M = {
		NotWindowsInvalidOptions = {
			TargetRenderFPS = true,
			TargetLogicFPS = true,
			ClientNetWorkTick = true,
		},
	}

	local function ResolveDisabledValueByOptionData(option)
		if type(option) ~= "table" or type(option.options) ~= "table" then
			return nil
		end

		local has_false = false
		local has_zero = false
		local has_off = false
		for _, item in ipairs(option.options) do
			local data = type(item) == "table" and item.data or nil
			if data == false then
				has_false = true
			elseif data == 0 then
				has_zero = true
			elseif data == "off" then
				has_off = true
			end
		end

		if has_false then
			return false
		end
		if has_zero then
			return 0
		end
		if has_off then
			return "off"
		end
		return nil
	end

	local function GetModConfigurationOptionsForCurrentMod()
		if KnownModIndex and KnownModIndex.GetModConfigurationOptions_Internal then
			local ok, options = pcall(KnownModIndex.GetModConfigurationOptions_Internal, KnownModIndex, modname, true)
			if ok and type(options) == "table" then
				return options
			end
		end

		if type(modinfo) == "table" and type(modinfo.configuration_options) == "table" then
			return modinfo.configuration_options
		end

		return nil
	end

	local function BuildConfigDisableRulesFromModInfo()
		local options = GetModConfigurationOptionsForCurrentMod()
		if type(options) ~= "table" then
			return nil
		end

		local rules = {}
		for _, option in ipairs(options) do
			if type(option) == "table" and type(option.name) == "string" and type(option.disabled_by) == "table" and type(option.disabled_by.option) == "string" then
				local rule = {
					name = option.name,
					option = option.disabled_by.option,
					value = option.disabled_by.value,
					values = option.disabled_by.values,
				}
				rule.disabled_value = option.disabled_value
				if rule.disabled_value == nil then
					rule.disabled_value = ResolveDisabledValueByOptionData(option)
				end

				if rule.disabled_value ~= nil then
					rules[#rules + 1] = rule
				else
					print("DisableBy skip no disabled value: " .. option.name)
				end
			end
		end

		if #rules == 0 then
			return nil
		end

		return rules
	end

	function _M:NoInjectorMain()
		push_no_injector_prompt(function() return luajit_crash:is_crash() end)
	end

	local function IsConfigDisabledByRule(rule, get_raw_config, get_local_config)
		local option_value = get_raw_config(rule.option, get_local_config)
		if rule.value ~= nil then
			return option_value == rule.value
		end
		if rule.values ~= nil then
			for _, v in ipairs(rule.values) do
				if option_value == v then
					return true
				end
			end
		end
		return false
	end

	local function HookGetModConfigData()
		local old_GetModConfigData = GetModConfigData
		local dynamic_disable_rules = BuildConfigDisableRulesFromModInfo()
		if dynamic_disable_rules then
			print("DisableBy rules loaded from configuration_options: " .. tostring(#dynamic_disable_rules))
		else
			print("DisableBy rules not available, skip runtime disable action")
		end
		local function get_raw_config(key, get_local_config)
			return old_GetModConfigData(key, get_local_config)
		end

		function GetModConfigData(key, get_local_config)
			if not os_is_windows and _M.NotWindowsInvalidOptions[key] then
				print("InvalidOptions: " .. key)
				return nil
			end

			if dynamic_disable_rules then
				for _, rule in ipairs(dynamic_disable_rules) do
					if rule.name == key and IsConfigDisabledByRule(rule, get_raw_config, get_local_config) then
						print("DisableBy: " .. key .. " by " .. rule.option)
						return rule.disabled_value
					end
				end
			end

			return get_raw_config(key, get_local_config)
		end
	end



	local function HookGameVersionUI()
		local TEMPLATES = require("widgets/redux/templates")
		local old_getbuildstring = TEMPLATES.GetBuildString
		local function format_vm_name(name)
			if name == "jit" then
				return "LuaJIT"
			elseif name == "_51" then
				return "Lua 5.1"
			elseif name == "game" then
				return "GameLua"
			elseif name == "jit_gen" then
				return "LuaJIT-Gen"
			end
			return tostring(name or "unknown")
		end

		local function get_vm_type_suffix()
			if not GameInjector or not GameInjector.DS_LUAJIT_get_vm_type_name then
				return "(LuaJIT)"
			end

			local backend_suffix = ""
			if GameInjector.DS_LUAJIT_get_render_backend_name then
				local ok_backend_name, backend_name = pcall(GameInjector.DS_LUAJIT_get_render_backend_name)
				if ok_backend_name and type(backend_name) == "string" and backend_name ~= "" then
					backend_suffix = "/" .. backend_name
				end
			end

			local ok_current_name, current_name = pcall(GameInjector.DS_LUAJIT_get_vm_type_name, 0)
			local ok_next_name, next_name = pcall(GameInjector.DS_LUAJIT_get_vm_type_name, 1)
			if not ok_current_name or not ok_next_name then
				return "(LuaJIT)"
			end

			current_name = format_vm_name(current_name)
			next_name = format_vm_name(next_name)
			if current_name ~= next_name then
				return string.format("(%s->%s%s)", current_name, next_name, backend_suffix)
			end
			return string.format("(%s%s)", current_name, backend_suffix)
		end

		TEMPLATES.GetBuildString = function()
			return (old_getbuildstring() or "") .. get_vm_type_suffix()
		end
	end


	local function filename2modname(filename)
		local prefix = "../mods/"
		local modname_prefix_pos = #"../mods/" + 1
		if startWith(filename, prefix) then
			-- fixed pos = ../mods/
			local pos = filename:find("/", #prefix + 1, true)
			if pos then
				return filename:sub(modname_prefix_pos, pos - 1)
			end
		end
	end


	function _M:GetModMainPath(injector)
		local modmain_path = debug.getinfo(1).source

		local modname = filename2modname(modmain_path)
		if modname then
			local modnames = { modname }
			local workshop_context_prefix = "workshop-"
			if startWith(modname, workshop_context_prefix) then
				modnames[#modnames + 1] = modname:sub(#workshop_context_prefix + 1)
			end
			for _, modname in ipairs(modnames) do
				local workshop_dir = injector.DS_LUAJIT_get_workshop_dir();
				if workshop_dir ~= nil then
					assert(type(workshop_dir) == "string")
					local workshop_dir_root = workshop_dir .. "/" .. modname .. "/"
					local io = rawget(_G, "io2") or io
					local ok, fp = pcall(io.open, workshop_dir_root .. "install.bat", "r")
					if ok and fp then
						fp:close()
						self.modmain_path = workshop_dir_root .. "modmain.lua"
						self.workshop_dir_root = workshop_dir_root
						break
					end
				end
			end
		end
	end

	function _M:GetModVersion(injector)
		local so_version = injector.DS_LUAJIT_get_mod_version()
		if so_version then
			assert(type(so_version) == "string")
		else
			so_version = "0.0.0"
		end
		self.so_version = so_version
	end

	local luajit_config = setmetatable({ filepath = "unsafedata/luajit_config.json" }, { __index = ModManagerFile })
	function luajit_config:create(modmain_path, DisableJITWhenServer, config)
		if config == nil then
			return {
				modmain_path = modmain_path,
				DisableJITWhenServer = DisableJITWhenServer,
			}
		else
			if modmain_path ~= nil then
				config.modmain_path = modmain_path
			end
			if DisableJITWhenServer ~= nil then
				config.DisableJITWhenServer = DisableJITWhenServer
			end
			return config
		end
	end

	function luajit_config:WriteConfig(modmain_path)
		if not TheNet:IsDedicated() then
			local DisableJITWhenServer = GetModConfigData("DisableJITWhenServer")
			self.data = self:create(modmain_path, DisableJITWhenServer)
			self:write_file(self.data)
		end
	end



	local function ReloadSim()
		print("need restart")
		scheduler:ExecuteInTime(0, function()
			c_reset()
		end)
	end

	function _M:SwitchVm(noreset)
		---@type string
		luavmType = GetModConfigData("LuaVmType")
		if type(luavmType) ~= "string" then
			return false
		end

		if luavmType:lower() == 'luajit' then
			luavmType = 'jit'
		end

		print("current vm type: ",
			GameInjector and GameInjector.DS_LUAJIT_get_vm_type_name and GameInjector.DS_LUAJIT_get_vm_type_name() or
			"unknown",
			"target vm type: ", luavmType)
		if GameInjector and luavmType ~= GameInjector.DS_LUAJIT_get_vm_type_name() then
			print("switch vm to ", luavmType)
			GameInjector.DS_LUAJIT_set_vm_type(luavmType)
			if not noreset then
				ReloadSim()
			end
			return true
		end
		return false
	end


	-- Klei IsModOutOfDate uses string inequality vs TheSim:GetWorkshopVersion.
	-- Local-newer workshop copies of this mod would still show as "out of date".
	-- When enabled, report local version for this modname if local >= workshop.
	local function InstallAllowLocalNewerWorkshopVersionHook()
		if GetModConfigData("AllowLocalNewerWorkshopVersion") == false then
			return
		end
		if TheSim == nil then
			return
		end
		-- TheSim is engine userdata: methods live on getmetatable(TheSim).__index.
		-- Direct field writes (TheSim.x = ...) raise "attempt to index a userdata value".
		local sim_mt = getmetatable(TheSim)
		sim_mt = sim_mt and sim_mt.__index
		if type(sim_mt) ~= "table" or type(sim_mt.GetWorkshopVersion) ~= "function" then
			return
		end
		if sim_mt.__luajit_allow_local_newer_workshop_version then
			return
		end
		sim_mt.__luajit_allow_local_newer_workshop_version = true
		local old_GetWorkshopVersion = sim_mt.GetWorkshopVersion
		sim_mt.GetWorkshopVersion = function(self, name, ...)
			local workshop_version = old_GetWorkshopVersion(self, name, ...)
			if name ~= modname then
				return workshop_version
			end
			if type(workshop_version) ~= "string" or workshop_version == "" then
				return workshop_version
			end
			local local_info = KnownModIndex and KnownModIndex:GetModInfo(modname)
			local local_version = local_info and local_info.version
			if type(local_version) ~= "string" or local_version == "" then
				local_version = modinfo and modinfo.version
			end
			if type(local_version) ~= "string" or local_version == "" then
				return workshop_version
			end
			if Version2Number(local_version) >= Version2Number(workshop_version) then
				return local_version
			end
			return workshop_version
		end
		print("AllowLocalNewerWorkshopVersion: hooked TheSim:GetWorkshopVersion for " .. tostring(modname))
	end

	function _M:AlwaysLoad(injector, VersionMissMatch)
		InstallAllowLocalNewerWorkshopVersionHook()
		AddGamePostInit(function()
			local workshop_dir_root = self.workshop_dir_root
			local PopupDialogScreen = require "screens/popupdialog"

			if should_show_dig() then
				if VersionMissMatch then
					local function update_mod()
						return injector.DS_LUAJIT_update(workshop_dir_root, 0) == 1
					end

					local btns = {}
					local version_info = translate({
						zh = "\n 模组版本:" .. modinfo.version .. " 模块版本:" .. self.so_version,
						en = "\n Mod version:" .. modinfo.version .. " Module version:" .. self.so_version
					})
					local content = translate({
						zh = [[当前luajit模组有更新,是否要执行更新?]] .. version_info,
						en = "The current luajit mod has been updated, do you want to execute the update?" ..
							version_info
					})
					if os_is_windows then
						btns[#btns + 1] = {
							text = STRINGS.UI.MAINSCREEN.RESTART,
							cb = function()
								update_mod()
							end
						}
					else
						content = translate({
							zh = [[当前luajit模组有更新,需要重新执行install.sh]] .. version_info,
							en = "The current luajit mod has been updated, should execute install.sh again" ..
								version_info
						})
					end

					btns[#btns + 1] = { text = STRINGS.UI.MAINSCREEN.CANCEL, cb = function() TheFrontEnd:PopScreen() end }
					TheFrontEnd:PushScreen(PopupDialogScreen(STRINGS.UI.MODSSCREEN.RESTART_TITLE, content,
						btns))
				end
			end

			-- motify ModConfigurationScreen

			local luajit_config_screen_ctor = function(self, client_config)
				local function uninstall_mod()
					if os_is_windows then
						injector.DS_LUAJIT_update(workshop_dir_root, 1)
					else
						TheFrontEnd:PushScreen(PopupDialogScreen(STRINGS.UI.MODSSCREEN.MODFAILTITLE, translate({
								zh = "当前操作系统不支持卸载luajit模组\n麻烦手动删除",
								en =
								"The current operating system does not support uninstalling the luajit mod\nPlease manually delete"
							}),
							{
								{ text = STRINGS.UI.MAINSCREEN.OK, cb = function() TheFrontEnd:PopScreen() end }
							}))
					end
				end

				local actions = self.dialog.actions
				if actions then
					self.uninstall = actions:AddItem(translate({ en = "uninstall mod", zh = "卸载模组" }),
						function()
							TheFrontEnd:PushScreen(PopupDialogScreen(STRINGS.UI.MODSSCREEN.RESTART_TITLE, translate({
									zh = "是否要卸载luajit模组?",
									en = "Are you sure you want to uninstall the luajit mod?"
								}),
								{
									{ text = STRINGS.UI.MAINSCREEN.RESTART, cb = function() uninstall_mod() end },
									{ text = STRINGS.UI.MAINSCREEN.CANCEL,  cb = function() TheFrontEnd:PopScreen() end }
								}))
						end)
					local sizeX, sizeY = actions:GetSize()
					local buttons_len = actions:GetNumberOfItems()
					local button_spacing
					-- 1,2,3,4 buttons can be big at 210,420,630,840 widths.
					local space_per_button = sizeX / buttons_len
					local has_space_for_big_buttons = space_per_button > 209
					if has_space_for_big_buttons then
						button_spacing = 320
					else
						button_spacing = 230
					end
					local button_height = -30 -- cover bottom crown
					actions:SetPosition(-(button_spacing * (buttons_len - 1)) / 2, button_height)
				end
			end
			local ModConfigurationScreen = KnownModIndex:IsModEnabledAny("workshop-3317960157") and
				require "widgets/remi_newmodconfigurationscreen" or require "screens/redux/modconfigurationscreen"
			local old_ctor = ModConfigurationScreen._ctor
			ModConfigurationScreen._ctor = function(self, _modname, client_config, ...)
				old_ctor(self, _modname, client_config, ...)
				if _modname == modname then
					-- Plugin Manager entry is available on all platforms (soft-absent when DLL missing).
					do
						local pm = require "plugin_manager_screen"
						-- The hand-off cleared GLOBAL.GameInjector; the module is loaded through
						-- require (GLOBAL env), so hand it the env-bound table.
						if pm.set_injector then
							pm.set_injector(GameInjector)
						end
						local actions = self.dialog and self.dialog.actions
						if actions then
							self.plugin_manager_btn = actions:AddItem(
								translate({ en = "Plugin Manager", zh = "插件管理" }),
								function()
									local ok, err = pcall(pm.open_plugin_manager)
									if not ok then
										print("[luajit] plugin manager open failed:", err)
									end
								end
							)
							local sizeX, sizeY = actions:GetSize()
							local buttons_len = actions:GetNumberOfItems()
							local space_per_button = sizeX / buttons_len
							local has_space_for_big_buttons = space_per_button > 209
							local button_spacing = has_space_for_big_buttons and 320 or 230
							local button_height = -30 -- cover bottom crown
							actions:SetPosition(-(button_spacing * (buttons_len - 1)) / 2, button_height)
						end
					end
					-- Uninstall remains Windows-only (native update path).
					if os_is_windows then
						luajit_config_screen_ctor(self, client_config)
					end
				end
			end

			local ModsScreen = require "screens/redux/modsscreen"
			local old_ModsScreen_ctor = ModsScreen._ctor
			ModsScreen._ctor = function(self, ...)
				old_ModsScreen_ctor(self, ...)
				if self.Apply then
					local old_Apply = self.Apply
					self.Apply = function(...)
						old_Apply(...)
						_M:SwitchVm(true)
					end
				end
			end
			require "config_patch_bootstrap.bootstrap" (modname)
		end)
	end

	function _M:Main()
		assert(GameInjector ~= nil, "Load GameInjector Failed!")

		self:GetModVersion(GameInjector)
		local VersionMissMatch = Version2Number(modinfo.version) < Version2Number(self.so_version)
		self:AlwaysLoad(GameInjector, VersionMissMatch)
		if VersionMissMatch then
			return
		end
		HookGetModConfigData()
		-- Client: confirm before enabling external luajit_plugin_pack mods.
		-- Prefer kleiloadlua+setfenv over modimport so a load failure cannot mark the whole mod failed.
		if not TheNet:IsDedicated() then
			pcall(function()
				local path = MODROOT .. "scripts/luajit_plugin_pack_enable_warn.lua"
				local chunk = kleiloadlua(path)
				if type(chunk) == "function" then
					setfenv(chunk, getfenv(1))
					chunk()
				elseif type(chunk) == "string" then
					print("[luajit] enable_warn load error: " .. chunk)
				end
			end)
		end
		-- Path A Lua PluginHost (AfterModMain). M4+ features load from plugins/init.
		-- Plugin chunks run in this mod's own (installer) env: it already carries the shared
		-- installer grant (GLOBAL proxy, jit/ffi/package, injector tables), MODROOT/loaders and
		-- the engine's Add*PostInit, so no second view or rebinding is needed.
		do
			local function run_mod_chunk(relpath)
				local path = MODROOT .. relpath
				local chunk = kleiloadlua(path)
				if type(chunk) == "string" then
					error(string.format("error loading %s:\n%s", path, chunk), 2)
				end
				if type(chunk) ~= "function" then
					error(string.format("expected function chunk for %s, got %s", path, type(chunk)), 2)
				end
				setfenv(chunk, env)
				return chunk()
			end
			local function config_for_mod(owning_modname, key)
				if owning_modname == nil or owning_modname == modname then
					return GetModConfigData(key)
				end
				if type(KnownModIndex) ~= "table"
					or type(KnownModIndex.GetModConfigurationOptions_Internal) ~= "function" then
					return nil
				end
				local ok, cfg = pcall(function()
					return KnownModIndex:GetModConfigurationOptions_Internal(owning_modname)
				end)
				if not ok or type(cfg) ~= "table" then
					return nil
				end
				for _, option in pairs(cfg) do
					if type(option) == "table" and option.name == key then
						if option.saved ~= nil then
							return option.saved
						end
						return option.default
					end
				end
				return nil
			end
			local PluginHost = run_mod_chunk("plugins/host.lua")
			local registry = run_mod_chunk("plugins/init.lua") or {}
			-- External enabled luajit_plugin_pack mods (faces only; native via C EarlyNative).
			-- One admission table per VM state: the C side resolves roots, checks the root
			-- manifest and arbitrates identity against built-ins and this process's native
			-- registrations. This mod only hands in the game's actual selection.
			do
				local ok_disc, discover = pcall(run_mod_chunk, "plugins/discover_external.lua")
				if ok_disc and type(discover) == "table" and type(discover.run) == "function" then
					local install_admissions = runtime and runtime.root
						and rawget(runtime.root, "_install_external_pack_admissions")
					local pack_root = GameInjector.DS_LUAJIT_external_pack_root
					local pack_readfile = GameInjector.DS_LUAJIT_pack_readfile
					local external_modnames = {}
					local pack_io_ready = type(install_admissions) == "function"
						and type(pack_root) == "function"
						and type(pack_readfile) == "function"
					if pack_io_ready then
						local function add_modname(candidate)
							if type(candidate) ~= "string" or candidate == "" then
								return
							end
							local compatible = true
							if type(KnownModIndex) == "table"
								and type(KnownModIndex.IsModCompatibleWithMode) == "function" then
								local okc, value = pcall(function()
									return KnownModIndex:IsModCompatibleWithMode(candidate)
								end)
								if okc then
									compatible = value ~= false
								end
							end
							if compatible then
								external_modnames[#external_modnames + 1] = candidate
							end
						end
						if type(ModManager) == "table" and type(ModManager.mods) == "table" then
							for _, entry in ipairs(ModManager.mods) do
								if type(entry) == "table" and type(entry.env) == "table" then
									add_modname(entry.env.modname)
								end
							end
						elseif type(ModManager) == "table"
							and type(ModManager.GetEnabledModNames) == "function" then
							local okn, names = pcall(function()
								return ModManager:GetEnabledModNames()
							end)
							if okn and type(names) == "table" then
								for _, candidate in ipairs(names) do
									add_modname(candidate)
								end
							end
						end
						local okb, bind_report = pcall(install_admissions, external_modnames)
						if okb and type(bind_report) == "table" then
							print(string.format(
								"[luajit][plugin-discover] admission bound=%s lua_only=%s native=%s",
								tostring(bind_report.bound_mods),
								tostring(bind_report.plugins_lua_only),
								tostring(bind_report.plugins_native)))
						elseif not okb then
							print("[luajit][plugin-discover] admission failed: " .. tostring(bind_report))
						end
					else
						-- Old core.vm or a state without the hand-off: no external Lua faces.
						print("[luajit][plugin-discover] skip reason=no_pack_io")
					end
					-- Candidate registration only; the Lua face loads when the owner env is
					-- known. The env hook below is installed before any other mod's modmain.
					local pending_external = {}
					if pack_io_ready then
						local ok_run, candidates = pcall(discover.run, {
							this_modname = modname,
							modnames = external_modnames,
							pack_root = pack_root,
						})
						if ok_run and type(candidates) == "table" then
							for i = 1, #candidates do
								local candidate = candidates[i]
								if type(candidate) == "table"
									and type(candidate.modname) == "string" then
									pending_external[candidate.modname] = candidate
								end
							end
						elseif not ok_run then
							print("[luajit][plugin-discover] run failed: " .. tostring(candidates))
						end
					end
					local package_load = run_mod_chunk("plugins/package_load.lua")
					-- The engine's kleiloadlua resolves DST virtual paths (`../mods/<dir>/...`) and
					-- refuses absolute ones, while the admission hands a canonical realpath. Read
					-- pack files through the injector instead: pack_readfile is scoped to the
					-- admitted root (identity pinned) and takes a pack-relative path, so the face
					-- loads the same bytes the manifest review saw, wherever the pack lives.
					local function pack_chunk_loader(candidate)
						local root = candidate.root
						local modname = candidate.modname
						local raw_loadstring = rawget(_G, "loadstring") or loadstring
						return function(path)
							if type(path) ~= "string" then
								return "pack read: path must be a string"
							end
							if path:sub(1, #root) ~= root then
								return "pack read: outside the pack root: " .. path
							end
							local rel = path:sub(#root + 1):gsub("^/+", "")
							if rel == "" then
								return "pack read: empty path"
							end
							local bytes, reason = pack_readfile(modname, rel)
							if type(bytes) ~= "string" then
								return "pack read " .. rel .. ": " .. tostring(reason)
							end
							if bytes:sub(1, 1) == "\27" then
								return "pack read " .. rel .. ": binary chunks are not accepted"
							end
							local chunk, err = raw_loadstring(bytes, "@" .. path)
							if chunk == nil then
								return tostring(err)
							end
							return chunk
						end
					end
					local function load_external_face(candidate, owner_env)
						local function config_lookup(key)
							return config_for_mod(candidate.modname, key)
						end
						local pack_api = {
							MODROOT = candidate.root,
							kleiloadlua = pack_chunk_loader(candidate),
							config_modname = candidate.modname,
							config_for_mod = config_for_mod,
							external = true,
							entry_file = "plugin_main.lua",
							expected_plugin_id = candidate.plugin_id,
							parent_env = owner_env,
							injector = GameInjector,
							game_lua_injector = GameLuaInjector,
							GetModConfigData = config_lookup,
							print = print,
							AddGamePostInit = owner_env and owner_env.AddGamePostInit or nil,
						}
						local ok, plugin = pcall(package_load.load_package_from_root,
							candidate.root, candidate.stem, pack_api)
						if not ok or type(plugin) ~= "table" then
							print("[luajit][plugin] external face failed mod="
								.. tostring(candidate.modname) .. ": " .. tostring(plugin))
							return
						end
						local ctx = {
							injector = GameInjector,
							game_lua_injector = GameLuaInjector,
							has_luajit = hasluajit,
							is_client = not TheNet:IsDedicated(),
							is_windows = os_is_windows,
							config = config_lookup,
							config_for_mod = config_for_mod,
						}
						local gate_ok = true
						if type(plugin.can_load) == "function" then
							gate_ok = plugin.can_load(ctx) and true or false
						end
						if gate_ok and type(plugin.when) == "function" then
							gate_ok = plugin.when(ctx) and true or false
						end
						if not gate_ok then
							print("[luajit][plugin] external face disabled mod="
								.. tostring(candidate.modname))
							return
						end
						local load_ok, err = pcall(plugin.load, ctx)
						if not load_ok then
							print("[luajit][plugin] external face error mod="
								.. tostring(candidate.modname) .. ": " .. tostring(err))
						else
							print("[luajit][plugin] external face loaded mod="
								.. tostring(candidate.modname))
						end
					end
					if manager then
						manager:add_env_hook(function(name, hooked_env)
							local candidate = pending_external[name]
							if candidate ~= nil then
								pending_external[name] = nil
								load_external_face(candidate, hooked_env)
							end
						end)
					end
				end
			end
			local host = PluginHost.new()
			host:register_all(registry)
			local gate_ctx = {
				injector = GameInjector,
				game_lua_injector = GameLuaInjector,
				has_luajit = hasluajit,
				is_client = not TheNet:IsDedicated(),
				is_windows = os_is_windows,
				-- nil when TheWorld is not ready yet; plugins fall back to TheWorld.
				-- Keep boolean false (client shard) distinct from nil (world not ready).
				is_mastersim = TheWorld and TheWorld.ismastersim,
				-- The captured real jit table (nil on a VM without LuaJIT).
				jit = jit,
				mod_env = env,
				config_for_mod = config_for_mod,
			}
			print(string.format(
				"[luajit][plugin] resolve has_luajit=%s is_client=%s LuaVmType=%s",
				tostring(gate_ctx.has_luajit),
				tostring(gate_ctx.is_client),
				tostring(GetModConfigData("LuaVmType"))))
			host:resolve(function(key) return GetModConfigData(key) end, gate_ctx)
			local lr = host:load_phase(PluginHost.Phase.AfterModMain)
			if not lr.ok then
				print("[luajit][plugin] AfterModMain load reported failures")
			end
			for _, ev in ipairs(host:events_list()) do
				if ev.status == PluginHost.Status.Failed
					or ev.status == PluginHost.Status.Disabled
					or ev.status == PluginHost.Status.Loaded then
					print(string.format(
						"[luajit][plugin] plugin=%s phase=%s status=%s reason=%s detail=%s",
						tostring(ev.plugin_id), tostring(ev.phase), tostring(ev.status),
						tostring(ev.reason), tostring(ev.detail)))
				end
			end
			_M.plugin_host = host
		end
		if self:SwitchVm() then
			return
		end
		self:GetModMainPath(GameInjector)
		HookGameVersionUI()
		luajit_config:WriteConfig(self.modmain_path)

		modimport("force_enable_mod")
	end

	if GameInjector then
		_M:Main()
	else
		_M:NoInjectorMain()
	end
end

-- Environment hand-off, before main's execution environment exists. The native entry binds
-- GameInjector/GameLuaInjector into this mod's env and returns the private root; the manager
-- installs from there and the real GLOBAL injector fields are cleared. A failure aborts the
-- mod: a half environment is worse than none.
--
-- Native side gate: the injector binds GameInjector into GLOBAL before this mod loads. Without
-- it (mod installed but never injected, or `-DontStarveInjectorDisable`) there is nothing to hand
-- off to, so nothing else is loaded here - no scripts/env, no runtime, no main, no plugins - and
-- only the install-failure notice remains.
local native_injector = _G.rawget(_G, "GameInjector")
if _G.type(native_injector) ~= "table"
	or _G.type(native_injector.InitializeModEnvironment) ~= "function" then
	print("[luajit] native GameInjector missing: the injector is not installed (run install.bat/.sh)"
		.. "; no module is loaded")
	push_no_injector_prompt(nil)
	return
end
local hand_off_env = _G.getfenv(1)
-- modrequire (scripts/env.lua) is how the hand-off loads its modules; the worldgen entry
-- point takes the same step before bootstrap.
modimport("scripts/env")
runtime = modrequire("scripts/luajit_env_bootstrap")

env = _G.getfenv(main)
-- `_G` stays the real GLOBAL from line 1: the chunk env resolves `GLOBAL` through the manager's
-- proxy (per-env extension fields) but `rawget(_G, ...)` must keep reading the engine's table,
-- e.g. config_patch_bootstrap's KnownModIndex probe.
local new_env = _G.setmetatable({}, {
	__index = function(t, k)
		local value = env[k]
		if value ~= nil then
			return value
		end
		return _G[k]
	end
})
_G.setfenv(main, new_env)

-- Workshop require goes through package.path + mod.manifest. Files under this
-- mod's scripts/ that are missing from the manifest (e.g. config_patch_bootstrap)
-- fail even though they exist on disk. Prefer MODROOT/scripts like modimport.
local _require = env.require
env.require = function(modulename)
	if package.loaded[modulename] ~= nil then
		return package.loaded[modulename]
	end

	local modulepath = string.gsub(modulename, "[%.\\]", "/")
	local filepath = env.MODROOT .. "scripts/" .. modulepath .. ".lua"
	local chunk = kleiloadlua(filepath)
	if type(chunk) == "string" then
		error(string.format("error loading module '%s' from '%s':\n%s", modulename, filepath, chunk), 2)
	end
	if type(chunk) == "function" then
		package.loaded[modulename] = true
		_G.setfenv(chunk, new_env)
		local result = chunk(modulename)
		if result ~= nil then
			package.loaded[modulename] = result
		end
		return package.loaded[modulename]
	end

	return _require(modulename)
end
_G.setfenv(env.require, new_env)
main()
