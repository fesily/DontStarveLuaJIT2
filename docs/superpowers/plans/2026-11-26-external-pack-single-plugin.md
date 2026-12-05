# 外部插件包 = 单插件（一个目录一个插件）调整计划

**Date:** 2026-11-26  
**Status:** Draft（待确认后实施）  
**Supersedes:** `docs/superpowers/specs/2026-08-08-external-plugin-discovery-design.md` §5、§5.1、§9（外部包布局与 Lua 发现）  
**Scope:** 外部包启用来源、发现、注册与 Lua 读通道。保留内置树 `<plugins>/plugin_<stem>/` 的布局和加载规则，以及 `list_plugin_packages`、inventory、plugin.manager 的接口。

---

## 0. 新契约（一句话）

外部 mod 的**根目录就是这一个插件的包目录**。根 `modinfo.lua` 同时声明 opt-in、插件身份和清单字段。原生模块与 Lua face `plugin_main.lua` 都放在根目录，`modmain.lua` 交给 DST 正常执行。`<mod>/plugins/` 内容不参与外部发现。

**身份只有一个：插件 id。** 不存在“包 id”：`plugin_id` 出现在外部 mod 根 modinfo 上时，它就是那个插件自己的 id（同一个文件既是标记、也是插件清单），不再有任何容器/组的身份。

```text
mods/workshop-1234567/          <- 一个外部包 mod == 一个 plugin
  modinfo.lua                   <- luajit_plugin_pack = true
                                   plugin_id = "vendor.feature"   -- 插件 id（不是包 id）
                                   (+ DST 引擎字段 / version / depends / configuration_options)
  modmain.lua                   <- 可选：DST 游戏入口
  plugin_main.lua               <- 可选：由 Lua PluginHost 执行的 face
  plugin_vendor_feature.dll     <- 可选：原生模块（Linux .so / macOS .dylib）
  scripts/                      <- 可选：face 自己的 modimport 根
```

| 事项 | 规则 |
|---|---|
| 属于外部插件包的判据 | 在相应阶段已启用、根清单通过 §4.1 的受限解析、marker 为布尔 `true` 且 `plugin_id` 合法 |
| 一个 mod 的插件数 | 最多加载同一插件的原生和 Lua 两个 face。`<mod>/plugins/` 内容一律忽略 |
| 原生模块 | 只计根目录下当前平台的 `plugin_*.<ext>`。1 个需要原生准入，0 个可为 Lua-only，≥2 个按 `ambiguous_module` 拒绝两个 face |
| 身份 | 只有 `plugin_id`（插件 id）；**包 id 全局删除**——没有字段、没有类型、没有日志槽位、没有文档位置 |
| `luajit_plugin_pack` | 仅剩“本 mod 是一个 LuaJIT 插件”的 opt-in/信任标记，不再携带任何身份 |
| 去重 | 原始 `plugin_id` 用于 host 与依赖。归一化 stem 也必须唯一，按 §2.3 仲裁 |
| Lua face 文件读取 | `DS_LUAJIT_pack_readfile(modname, relpath)` 只读当前 `lua_State` 本轮准入表内的 mod 根 |
| 旧式容器包 | 发现 `<mod>/plugins/` 时记录一次 `legacy_container_layout`。根目录仍按同一规则判断 |

---

## 1. 现状盘点（改动面）

| 位置 | 现状 |
|---|---|
| `src/DontStarveInjector/core/ExternalPluginDiscovery.cpp:92-134` | `list_pack_modules_under_mod`：枚举 `<mod>/plugins/plugin_*/<stem>.<ext>` |
| `src/DontStarveInjector/core/ExternalPluginDiscovery.cpp:136-222` | `discover_and_load_external_plugins`：gate（`parse_plugin_pack_modinfo`）→ 上述枚举 → `path_under_root` → `load_fn` |
| `src/DontStarveInjector/core/ExternalPluginDiscovery.hpp:14-43` | 对外暴露 `list_pack_modules_under_mod` + `ExternalDiscoverReport` |
| `src/DontStarveInjector/core/DynamicPluginLoader.cpp:260-270` | `load_all` 末尾调用外部发现，`load_fn` 绑定到本实例的 `load_module_path` |
| `src/DontStarveInjector/core/DynamicPluginLoader.cpp:283`、`:34-51` | 去重：`mark_stem_handled(handled_stems_, stem_from_module_path(path))`；`stem_from_module_path` 取**父目录名** |
| `src/DontStarveInjector/core/PluginPackModinfo.cpp` | 执行 `modinfo.lua` 后才检查 marker。当前 base 库仍有 `loadfile` 和 `dofile` |
| `src/DontStarveInjector/core/EnabledDstMods.cpp` | 启用名单只来自显式环境变量；`../mods` 和 `mods` 仅用于解析根目录，未覆盖 Workshop 内容目录且 `workshop-` 名字会重复加前缀（`:108-129`） |
| `Mod/plugins/discover_external.lua:79-110` | `list_package_dirs`：`api.list_dir` → `api.package_dirs_for_mod` → `TheSim.ListDirectory`，全部按 `plugin_` 前缀过滤 |
| `Mod/plugins/discover_external.lua:137-200` | gate + 每个 dir 调 `load_package_from_root(package_root, stem, pack_api)` |
| `Mod/modmain.lua:786-800` | `package_dirs_for_mod` 恒返回 `{}`（生产环境 Lua 侧外部 face 实际为 0） |
| `src/.../plugin_core_vm/injector/GameLuaModule.cpp:1247-1272` | `DS_LUAJIT_readfile_abs` 的 jail 是**本 mod 的插件根**，读不到别的 mod |
| `tests/plugin/test_external_plugin_discovery.cpp:44-80` | 直接测 `list_pack_modules_under_mod` |
| `tests/plugin/test_external_discover_gate.cpp` | fixture 用 `<mod>/plugins/plugin_x/plugin_x.<ext>` |
| `tests/fixtures/external_pack_mod/` | 容器布局 fixture |
| `tests/plugin/discover_external_spec.lua` + `run_discover_external.py` | 假 api 含 `list_dir` / `package_dirs_for_mod` |
| `docs/plugin-system.md:993-1045`（第一个 `## 14`，External `luajit_plugin_pack` mods；`:1050` 另有重号 `## 14`） | 外部包布局/作者清单仍是容器布局 |

关键事实：`stem_from_module_path` 取父目录名，所以“模块直接放在 mod 根”时它会给出去 `workshop-1234567` 这样的 stem —— 不能直接复用，必须显式传 stem。

启用状态的两个时间点见 `DontStarveInjector.cpp` 的 `Inject` 和已安装 DST 的 `scripts/mods.lua:431–570`。前者完成原生注册和 `EarlyNative` 后，游戏才构造本轮 `ModManager.mods` 并执行各 mod 的 `modmain.lua`。

---

## 2. 判定链（改后）

### 2.1 C（EarlyNative）

沿用 `Inject(isClient)` 的角色参数。外部原生与内置模块一样在 option cascade 刷新、VM 替换和 `EarlyNative` 前完成注册，资格由上一次会话已落盘的启动配置决定。`mods/modsettings.lua`（`ForceEnableMod`）与运行期 `-force_enable_mods` 均不授予外部原生权限（命中时记 `runtime_enable_no_native`）。

| 进程 | 原生权限来源 |
|---|---|
| 客户端 | 要求 `sdk::steam::Initialize` 已捕获非零 `steam_account_id`。先按显式 `-persistent_storage_root` / `-conf_dir`（缺省回退平台 Klei 根）拼接 `<account_id>/client_save`，禁用空账号最新目录回退。按补丁生效后的有效分支选文件（`AppVersionDevPatch` 为真或 `core.vm.build_type` 原始值为 `"dev"` 时读 `modindex_dev`，`release`、`staging` 等其余分支读 `modindex`），用 `GetPersistentString` 解码。要求记录 `enabled == true`，排除 `temp_disabled`、`disabled_bad`、`disabled_incompatible_with_mode`，并要求根清单 `client_only_mod == true`。临时启用、联机下发和其他账号的记录不授予原生权限 |
| 专用服 | 用 `GetServerGameInfo` 的实际 `persistent_storage_root`、`conf_dir`、`cluster`、`shard` 定位 `modoverrides.lua`：显式 `-ownerdir` 优先；未指定时优先无 owner 标准路径 `<conf_dir>/<cluster>/<shard>/modoverrides.lua`（不存在时回退 `<conf_dir>/<cluster>/modoverrides.lua`），不将客户端数字 `<account_id>/` 目录视为专用服 owner；仅当标准路径不存在且非账号 owner 子目录命中 ≥2 个时记 `ambiguous_owner` 并跳过外部原生，不合并多个档案；只接受 `enabled == true` |

启动配置不可读、身份未确定或目录解析歧义时拒绝该候选并记录原因。删除 `DS_LUAJIT_CLIENT_ENABLED_MODS` 与 `DS_LUAJIT_MODSETTINGS_PATH` 名单直通；保留的 `DS_LUAJIT_*` 测试接缝只向单测注入档案路径或安装根，生产入口不从环境变量补启用名单。安装根映射抽成无状态函数供 §2.1 与 §2.2 共用：本地 mod 查 `<game_install>/mods/<modname>`；`workshop-<数字>` 按数字 id 查 Workshop 内容根（UTF-8 `-ugc_directory/content/322330` 优先；未传时客户端取由可执行文件路径推导的 `<steamapps>/workshop/content/322330`，不引入 `ISteamUGC` 订阅枚举；专用服启动期取 `<game_install>/ugc_mods/<cluster>/<shard>/content/322330`，运行期另纳入 `GetWorkshopDirectory()` 已捕获的服务器 UGC 根）。根映射不可确认时拒绝，存在多个不同的可用根时记录 `ambiguous_root`，同一 canonical 根只算一次。路径按 UTF-8 转换，排除本 mod 和越出安装基目录的候选。

```text
当前账号或 shard 的启动配置 → 已启用候选 → canonical mod 根
  → 受限清单解析 → 当前平台模块计数 → §2.3 仲裁
  → 以期望 plugin_id 注册原生模块 → 记录原生准入结果
```

`EarlyNative` 随进程启动执行一次。之后才启用或才安装的原生包需重启后再参加准入。

### 2.2 Lua（AfterModMain）

本 mod 的 `modmain.lua` 运行时，遍历游戏已建立的 `ModManager.mods` 数组取每个元素的 `env.modname`（禁用在本 mod `priority = 2e53` 时仅含自身的 `ModManager:GetEnabledModNames()`），并用 `KnownModIndex:IsModCompatibleWithMode` 过滤，覆盖本轮实际选中的本地 mod、Workshop mod 和客户端共享 mod。DST 已在生成 `ModManager.mods` 前应用 shard override 和临时启停。安装方通过当前 `lua_State` 专属的私有建表闭包提交该名单，C 仅调用 §2.1 的无状态根映射器（不叠加启动启用门控）并在当前 `lua_State` 保存本轮准入结果（`worldgen` 状态不运行 `modmain.lua`，不建表，读接口自然拒绝）。同一 `lua_State` 重新建表时替换该 state 的读权限，保留进程的原生注册。查根和读文件时只查当前 `lua_State` 已建表。

| 根目录内容 | Lua 准入 |
|---|---|
| `plugin_main.lua` 且无当前平台模块 | 清单合法、游戏实际选择且通过 §2.3 可进入 Lua host。客户端共享 mod 支持此布局 |
| `plugin_main.lua` 且有一个当前平台模块 | 另需同一 `modname`、canonical 根、模块路径和 `plugin_id` 的原生注册成功记录。模块打开或注册失败、路径或身份变更时跳过 Lua face。注册成功后，两个 host 各自执行自己的配置和依赖门控 |
| 无 `plugin_main.lua` | 已接受原生模块时记 `native_only`，两个入口均缺时记 `no_entry`。`modmain.lua` 不参与判断 |
| ≥2 个当前平台模块或路径检查失败 | 拒绝该包，沿用 C 侧判定原因 |

本进程已见过当前根的原生模块时，运行中移除模块不会将该包重新归类为 Lua-only。变更布局后重启，避免绕过启动判定。

只有 Lua PluginHost 能运行 `plugin_main.lua`。配置、`when` 或依赖拒绝时该入口执行零次。`pack_api.external = true`、`config_modname = modname`；`when`/`can_load` 与 `load` 两个阶段均剥离 `injector/mod_env/controller`，且环境查询保持 injector 屏蔽。

### 2.3 两个 face 的身份和去重

一条准入记录存 `modname`、canonical 根、原始 `plugin_id`、stem 与原生判定。C 唯一计算 stem，按 UTF-8 字节将非 `[A-Za-z0-9_]` 替换为 `_`，保留 ASCII 大小写。Lua 直接消费 C 的 id 和 stem。

1. 先保留内置的目录 stem、已注册原生 id 与其归一化 stem，以及内置 Lua 包和三个 flat face（`jit.tailcall`/`jit_tailcall`、`network.entity`/`network_entity`、`jit.runtime`/`jit_runtime`）的 id 与 stem。C 侧在单一常量表声明内置预留集（不新增构建期生成文件），由 `tools/check_plugin_package_identity.py`（`plugin_package_identity`）核对该常量表与 `Mod/plugins/init.lua`、各内置 `modinfo.lua` 及原生 `manifest().id` 一致。内置 host 的注册与优先顺序保持原规则。
2. 原生候选按 `modname` 的 UTF-8 字节序处理，同一 canonical 根只接纳一次。内置 `load_directory` 保持现有 `handled_stems_` 预占语义不变；外部候选只有在原生登记事务发布成功后才占用准入表的 id 与 stem。原始 id 或 stem 已被占用时，候选按 `duplicate_stem` 整包拒绝。原生注册的唯一 `PluginManifest::id` 必须与声明逐字节相等。
3. Lua 准入先继承内置与本进程已注册原生的占位，再按同一顺序仲裁实际选中的 Lua-only 包。已注册的原生包只能附加自己的 Lua face。外部候选命中任一已占用键时跳过，防止 `a.b` 与 `a_b` 分别进入两个 host。运行期间不替换已经注册的原生赢家。
4. Lua package 执行根清单后核对 `plugin_id` 和布尔 marker，再构造 plugin 对象。身份不符记录 `plugin_id_mismatch` 并拒绝该 face。原生身份不符时拒绝整包。已注册原生的占位保留到进程结束。

---

## 3. 决策表

| # | 决策 | 取值 | 理由 |
|---|---|---|---|
| D1 | 外部包布局 | mod 根即包根，**不扫描** `plugins/` | 用户要求；同时消掉“包 id / 插件 id”两级身份 |
| D2 | 原生模块定位 | 只计当前平台扩展名（Windows `.dll`、Linux `.so`、macOS 同时计 `.dylib` 与 `.so`）。根目录最多一个候选，文件名无需等于 stem | 跨平台安装可并存非当前平台二进制；macOS 同时出现 `.dylib` 与 `.so` 按歧义拒绝 |
| D3 | 去重 | 原始 id 与归一化 stem 共用 §2.3 的占位和排序 | 两个 host 获得同一赢家，内置优先 |
| D4 | `plugin_id` 校验 | 非空、≤96 字节、不含 斜杠、反斜杠、冒号、`..`、空白或控制字符，允许合法非 ASCII UTF-8 | 日志、host 和路径边界使用同一判定 |
| D5 | Lua face 文件访问 | `DS_LUAJIT_external_pack_root(modname)` 与 `DS_LUAJIT_pack_readfile(modname, relpath)` 查询当前 `lua_State` 的本轮准入表，建表闭包仅存于该 state 的 `private_root` | C 持有根路径与每 state 权限，读请求只提供 mod 名和包内相对路径 |
| D6 | face 入口 | 根 `plugin_main.lua` 由 Lua PluginHost 加载，根 `modmain.lua` 由 DST 加载 | 保持 host 门控和独立执行次数 |
| D7 | 旧容器包 | 忽略 `<mod>/plugins/`，每个根告警一次 `legacy_container_layout` | 迁移诊断与根入口判定独立 |
| D8 | 内置树 | 完全不动（容器布局、`list_plugin_packages`、inventory、manager） | 本次只收窄“外部包”语义 |
| D9 | `plugin_dummy` | 保留为内置包；`luajit_plugin_pack` 在**加载后脸**上的“跳过自身注册表”语义保留（`Mod/plugins/init.lua:231-236`），文档标注为 legacy fixture 用法 | 它承担 C 冒烟/部署/清单测试，搬迁代价与本次目标无关 |
| D10 | `package_load.lua` | 保留 `load_package_from_root(root, stem, api)` 签名，为 external 分支加 `entry_file` 和 `expected_plugin_id`，且外部校验不强制旧版 DS/RoG/三角色字段显式齐全 | 内置 face 仍使用 `modmain.lua` 和严格内置字段校验；普通 Workshop 外部 mod 可省略旧兼容字段 |
| D11 | 身份 | 只保留 `plugin_id`。原生和 Lua 清单均须匹配准入记录，`luajit_plugin_pack` 只作 opt-in | 一个声明身份对应一个插件 |
| D12 | 启用来源 | 按 §2.1 的启动配置决定原生准入，按 §2.2 的游戏名单决定本轮 Lua 准入 | 原生时序早于游戏 mod 名单。临时联机启用不授予进程内原生执行权限 |

---

## 4. 代码改动

### 4.1 C core


**`core/EnabledDstMods.*`、`config/path/ConfigPaths.*`、`loader/bootstrap/InjectorBootstrap.*`、`sdk/steam/Workshop.*`**

- 将启动启用档案解析和无状态安装根映射拆开。客户端按 §2.1 校验非零 `steam_account_id`、解析显式 `-persistent_storage_root` / `-conf_dir` 并按有效分支选取 `modindex` 或 `modindex_dev`（不复用 `ConfigPaths.cpp:204` 的 `_dev` 规则，禁用 `GetClientSaveDir("")` 最新目录回退）。专用服复用 `GetServerGameInfo`，按 §2.1 的优先级选取 `modoverrides.lua` 并排除客户端数字账号目录。两类档案均走下述受限解析；删除 `DS_LUAJIT_CLIENT_ENABLED_MODS` 与 `DS_LUAJIT_MODSETTINGS_PATH`，仅保留测试档案路径与根路径注入接缝。
- 提取并复用 `InjectorBootstrap.cpp:257-291` 的 UTF-8 `-ugc_directory` 解析与基于可执行文件路径的 `<steamapps>/workshop/content/322330` 推导（替换 `Workshop.cpp` 依赖进程 CWD 的相对回退与窄字符命令行读取），专用服启动期另支持 `<game_install>/ugc_mods/<cluster>/<shard>/content/322330`，运行期合并 `GetWorkshopDirectory()` 已捕获目录。根映射返回经严格边界校验的 canonical 路径；运行时才确认的目录可接纳 Lua-only，含原生模块的包仍须匹配启动记录。

**`core/ExternalPluginDiscovery.*`、`core/DynamicPluginLoader.*`、`core/PluginHost.*`**

- 启动准入表、内置身份预留常量表与受限清单解析器单点编译在 `Injector` 内，通过 `DS_INJECTOR_CXX_API` / `DONTSTARVEINJECTOR_API` 向 `plugin_core_vm` 导出只读查询、根映射与清单解析接口；`plugin_core_vm` 绝不重复编译这些 TU。
- 删除 `list_pack_modules_under_mod`。新增 `list_pack_modules_at_root`、`pack_stem_for_id`、内置身份预留常量表及 §2.3 仲裁逻辑。D2 模块计数先识别当前平台候选（macOS 同时计 `.dylib` 与 `.so`），≥2 个时拒绝整个候选。唯一文件须通过 §4.2 的严格根内检查。启动期 `ExternalDiscoverReport` 的 `mods_accepted` 改为 `plugins_accepted`（统计启动期原生注册成功数）；`AfterModMain` 建表单独返回本轮 Lua 准入统计（含 `plugins_lua_only`）。
- `load_fn` 传递 `module_path`、`stem` 和期望 `plugin_id`。`load_module_path` 的外部入口使用传入 `stem`，仅在登记事务发布成功后写入外部准入占位；内置 `load_directory` 保持原父目录 `stem` 与 `handled_stems_` 行为。
- 为 `PluginHost` 增加模块登记窗口暂存队列：窗口期间 `register_plugin`、`register_option_schema`、`register_service`、`register_game_injector_export` 和 `register_signature_provider` 均先写入窗口暂存并记录提交次数与键冲突，不直接改正式表。外部模块必须恰好提交 1 个 `IPlugin`、`manifest().id` 逐字节匹配、无键冲突、返回 `true` 且无异常，才一次性发布到正式表并占用 `id`/`stem`；否则丢弃全部暂存。`load_library`、`abi_mismatch`、`missing_init` 失败直接关闭句柄；已进入 `ds_plugin_module_init` 但被拒绝或失败的模块丢弃暂存并保留句柄不 `dlclose`，防止静态构造/析构悬垂。

**`core/PluginPackModinfo.*` → `core/ExternalPluginModinfo.*`（改名，见 §4.5）**

- 重命名类型、解析函数和 gate 为 `ExternalPluginModinfo`、`parse_external_plugin_modinfo` 和 `external_plugin_trust_ok`。提取布尔 `luajit_plugin_pack`、`plugin_id`、可选布尔 `client_only_mod`（缺省按 `false` 处理）。`plugin_id_is_safe` 在此实现，供两个阶段共用。
- 启动准入解析每个 canonical 根时缓存已审核的 `modinfo.lua` 原始字节与摘要。Lua 建表对相同根且磁盘字节未变的候选直接复用缓存，新增或变更候选在建表时经 `Injector` 导出解析一次（双 face 仍须与启动记录完全匹配）。`DS_LUAJIT_pack_readfile(modname, "modinfo.lua")` 直接返回建表缓存的已审核字节，读 API 永远不执行清单。
- 受限 Lua 解析器（供 `modinfo.lua`、`modindex` 解码文本、`modoverrides.lua` 共用）：先校验路径边界与文件大小上限，并显式拒绝 `"\x1bLua"` 字节码前缀；用带内存上限的自定义 `lua_Alloc` 创建独立 PUC Lua 5.1 state，配合 `LUA_MASKCOUNT` 指令预算钩子执行。沙箱环境**不提供** `_G`、`package`、`io`、`os`、`debug`、`coroutine`、`load*`、`dofile`、`pcall`、`xpcall`、`collectgarbage`、`newproxy`、`string.dump`（无 `pcall`/`xpcall` 保证指令超限不可被脚本捕获），仅显式提供 `folder_name`、`locale`、`ChooseTranslationTable`、无副作用基础纯函数（`tostring`/`tonumber`/`type`/`ipairs`/`pairs`/`next`/`select`/`unpack`）及浅拷贝只读 `string`（去 `dump`）/`table`/`math`，支持 `DataDumper` 顶层 `return { ... }` 与嵌套表（如 `temp_config_options`、`configuration_options`）。引用 `TheNet` 等引擎运行期全局的清单按解析失败关闭资格。
- `tests/CMakeLists.txt` 的 dynamic loader、modinfo、discovery、gate 四处源文件列表，以及 `src/DontStarveInjector/CMakeLists.txt` 同步改名；将 runner 列表、目标、CTest 注册迁移为 `test_external_plugin_modinfo` / `external_plugin_modinfo`；为 `test_enabled_dst_mods` 补齐 `ConfigPaths.cpp`、`OwnerDirs.cpp`、`InjectorHostConfig.cpp`、`game_info.cpp`、`PersistentString.cpp` 与 `spdlog` 依赖。

### 4.2 C → Lua 导出（`plugin_core_vm/injector/GameLuaModule.cpp`、`game/GameLuaContext.cpp`）

- 在 `luaopen_GameInjector` 以保留精确多返回值的 C 闭包注册 `DS_LUAJIT_external_pack_root(modname)` 与 `DS_LUAJIT_pack_readfile(modname, relpath)`，均按调用方 `lua_State*` 查询当前 state 的本轮准入表。前者返回 `root, plugin_id, stem, has_lua_face`，拒绝时返回 `nil, reason`。后者返回文件内容或 `nil, reason`，区分未准入、缺文件和读失败。当前 `lua_State` 尚未建表（含 `worldgen` 状态）时一律拒绝。
- `GameLuaContext.cpp` 的 `initialize_mod_environment` 增加每 `lua_State` 单次消费门闩（同一 state 第二次调用直接拒绝），并在返回的 `private_root` 表上挂载仅绑定当前 state 的私有建表闭包（绝不挂在公开 `GameInjector` 表上）。安装方传入从 `ModManager.mods` 收集的 compatible 名单，闭包调 `Injector` 导出结合当前注入角色完成根映射、清单审核与 §2.3 仲裁并替换本 state 准入表。`DS_LUAJIT_readfile_abs` 继续只服务原内置根。
- 严格根内读取与边界检查实现在 `Injector` core 中，供外部清单、外部原生模块路径与 `DS_LUAJIT_pack_readfile` 共用：以准入表保存的 canonical 根为准，拒绝空值、NUL、`..`、绝对路径、盘符相对路径或带根目录/根名称的 Windows 路径，且**外部包根内禁止任何符号链接或重解析点**。POSIX 以根目录 fd 逐级 `openat(..., O_NOFOLLOW)` 打开并校验常规文件；Windows 对根句柄与目标常规文件句柄统一调用 `GetFinalPathNameByHandleW` 归一化 `\\?\` / `\\?\UNC\` 前缀，再用 `CompareStringOrdinal(..., TRUE)` 做 Unicode 大小写无关的完整目录组件前缀校验。规范化、文件类型或归属无法确认即拒绝，无词法回退。内置树调用方继续使用原 `path_under_root`。

### 4.3 Lua

**`Mod/scripts/luajit_env_bootstrap.lua` 与 `Mod/modmain.lua`**

- `luajit_env_bootstrap.lua` 保持一次性交接语义，`modmain.lua` 从 `runtime.root` 取出当前 `lua_State` 的私有建表闭包，遍历 `ModManager.mods` 取 `env.modname` 并经 `KnownModIndex:IsModCompatibleWithMode(m)` 过滤后提交本轮名单（`Mod/modworldgenmain.lua` 不调用建表闭包）。移除 `mod_root_for` 和 `package_dirs_for_mod`。从局部 `GameInjector` 取两个读导出，确认与建表闭包均为函数后创建 `pack_root` 和 `pack_readfile` 回调；任一缺失时仅记录一次 `no_pack_io` 并跳过外部 Lua 发现。

**`Mod/plugins/discover_external.lua`、`Mod/plugins/package_load.lua` 与 `Mod/plugins/host.lua`**

- 移除目录枚举、按 `client_only_mod` 取名单及 Lua 侧的 stem 推导。`discover.run` 消费本轮游戏名单与 `pack_root(modname)` 返回值；`has_lua_face == false` 时跳过，无权限和读失败保留各自原因。
- 设置 `pack_api.entry_file = "plugin_main.lua"`、`expected_plugin_id`、`external = true`、`modname = modname` 和 `config_modname = modname`。`load_package_from_root` 在 `external` 分支给生成的 plugin 表设置 `external = true`，执行清单后校验布尔 marker、`expected_plugin_id` 与必要字段（不强制旧版 DS/RoG/三角色字段显式齐全），host 按原始 `plugin_id` 注册。内置入口仍默认 `modmain.lua` 与原严格字段校验。
- 外部包加载直接使用包内相对路径调用 `pack_readfile(modname, "modinfo.lua")`、`pack_readfile(modname, "plugin_main.lua")` 与 `pack_readfile(modname, normalize_modimport_name(name) .. ".lua")`（`pack_root` 返回的 `root` 仅用于设置局部 `MODROOT` 和日志，不做绝对路径前缀反切）。加载回调以本 VM 的 `loadstring` 编译文本并带上 `@` chunk 名返回函数或具体错误，禁止沿用会回到本 mod 根的 `package_modimport`。`host.lua` 在 `resolve` 调用 `when`/`can_load` 前与 `package_load.lua` 在 `load` 内同样对 `plugin.external == true` 剥离 `injector/mod_env/controller`，维持 owner env fallback、配置查询及注入接口隔离。
- 单个候选失败不阻断其他候选。区分发现阶段的 `register`/`skip` 与 host 执行结果，fixture 使用入口内的可观测副作用断言执行。

### 4.4 删除清单（clean cutover）

| 项 | 说明 |
|---|---|
| `list_pack_modules_under_mod`（decl+def+测试） | 外部容器语义的唯一载体 |
| `discover_external.lua` 的 `list_package_dirs`/`default_mod_root` | 名字过滤 + readdir 猜测全部作废 |
| `modmain` 的 `package_dirs_for_mod` / `mod_root_for` | 改用本轮游戏名单和 C 准入导出 |
| `tests/plugin/test_external_plugin_discovery.cpp:44-80` | 替换为新定位函数测试 |
| `tests/fixtures/external_pack_mod/plugins/` | 改为根布局模板 |
| `tests/plugin/discover_external_spec.lua`、`package_load_spec.lua`、`plugin_host_lua_spec.lua` 中的容器枚举/旧假接口用例 | 迁移为根布局、`pack_root`/`pack_readfile` 假接口、`when` 隔离与外部字段校验用例 |

保留：`DS_LUAJIT_readfile_abs`、`DS_LUAJIT_plugin_root`、`DS_LUAJIT_list_plugin_packages`（内置树用）、`parse_external_plugin_modinfo`、`EnabledDstMods`。

### 4.5 “包 id”引用清单（现存 → 处理）

现状：**仓库里没有 `pack_id` 字段**。“包 id”是外部 mod 根 modinfo 上 `plugin_id` 的**语义角色**——同一个字段名被当成容器 id 使用，同时每个 `plugins/plugin_x/modinfo.lua` 里又有自己的 `plugin_id`，这就是两级身份。以下是把该语义彻底清掉的全部触点：

| 引用位置 | 现状 | 处理 |
|---|---|---|
| `core/PluginPackModinfo.hpp:7-26` | 类型名带 pack；注释“Fields beyond marker + plugin_id are ignored”；字段 `plugin_id` 被当包 id | 改名 `ExternalPluginModinfo` / `parse_external_plugin_modinfo` / `external_plugin_trust_ok`；字段名保留，注释改为“插件 id（唯一身份）” |
| `core/PluginPackModinfo.cpp:66-68` | gate 校验 marker 与非空 id | 改名并接入 §4.1 的受限解析及 `plugin_id_is_safe` |
| `core/ExternalPluginDiscovery.cpp:183-186` | `accept mod=%s id=%s`（打印的是包 id 位置上的 `plugin_id`） | `accept mod=%s plugin_id=%s` |
| `core/ExternalPluginDiscovery.cpp:212-216` | `load mod=%s id=%s module=%s` | `load mod=%s plugin_id=%s module=%s` |
| `core/ExternalPluginDiscovery.hpp:22-28` | `mods_seen / mods_accepted / modules_loaded` | 启动期报表改为 `mods_seen / plugins_accepted / modules_loaded`；Lua 本轮建表统计独立计数 `plugins_lua_only` |
| `tests/plugin/test_plugin_pack_modinfo.cpp`（整文件） | 旧类型、函数、目标和测试名 | 改为 `test_external_plugin_modinfo.cpp`、目标 `test_external_plugin_modinfo`、CTest `external_plugin_modinfo`，同步 runner 列表 |
| `tests/plugin/test_external_discover_gate.cpp:98-123` | fixture `plugin_id="vendor.x"` + `mods_accepted` 断言 | 语义即插件 id（fixture 不需改值）；断言改 `plugins_accepted`；补 `plugin_id_is_safe` 反例 |
| `Mod/plugins/discover_external.lua:150-151` | `skip … reason=missing_plugin_id` | 保留（现在字面即“缺插件 id”） |
| `Mod/plugins/discover_external.lua:199-202` | `load mod=… id=… stem=…` | 发现阶段使用 `register mod=… plugin_id=… stem=…`，执行结果由 Lua host 报告 |
| `src/DontStarveInjector/plugins/plugin_dummy/modinfo.lua:3,18-20` | `:3` 描述含“Smoke external luajit_plugin_pack …”，`:18-20` 为 marker 与 `plugin_id = "debug.dummy"` | 描述与注释改为“内建 fixture：该包本身就是一个插件；marker 只用于不被本 mod 自己的注册表加载”；`plugin_id` 值不变 |
| `tests/fixtures/external_pack_mod/modinfo.lua` + `README.md` | `plugin_id = "example.external"` 当包 id 用；`client_only_mod = false`；布局是容器 | `plugin_id` 值不变（成为插件 id），作为专用服/共享模板改成根布局；客户端原生用例由 harness 生成 `client_only_mod = true` 变体；README 写“一个 mod = 一个插件” |
| `docs/plugin-system.md:993-1045`（第一个 `## 14`） | 外部包 = marker + plugin_id + `<mod>/plugins/plugin_*` | 全量重写：单一插件 id、根即包、无包 id；作者清单去掉容器布局并顺延后续重号标题 |
| `docs/plugin-system.md:337-340` | 内置包上的 `luajit_plugin_pack` 被称作 “external pack faces” | 标注为 legacy fixture 用法（`plugin_dummy`）；marker 只表“这是插件”，不携带身份 |
| `docs/superpowers/specs/2026-08-08-external-plugin-discovery-design.md:84-101`（§5/§5.1） | 两级 id、容器布局、“Variant B 可选” | 头部加 `Superseded in part by 2026-11-26 plan`；正文保留为历史 |
| `docs/superpowers/plans/2026-08-08-external-plugin-discovery.md` | 历史计划里的 pack id | 不改历史；本计划为准 |
| `Mod/scripts/luajit_plugin_pack_enable_warn.lua` | 只用 marker，不读 id | 不改（客户端文案属 mod 级风险提示，与身份无关） |
| `src/DontStarveInjector/plugins/plugin_manager/PluginLocalInventory.cpp:144`、`tools/gen_plugins_manifest.py:20-35`、`tools/check_plugin_package_identity.py` | 内置 stem→id 映射与校验器 | 原映射服务内置树保持不动；扩展 `check_plugin_package_identity.py` 同时校验 C 侧内置身份预留常量表（含 3 个 flat face）与 `Mod/plugins/init.lua`、各内置 `modinfo.lua` 一致 |

规则：改完后全仓库（除 `3rd/` 与历史文档）**不得再出现把 `plugin_id` 称为包 id 的表述**，也不得出现 `pack_id`/`packId` 之类新字段。

---

## 5. 验收

| 测试 | 必须能观察到的结果 |
|---|---|
| `enabled_dst_mods` | 通过测试档案/根注入接缝（不依赖宿主真机 `Documents\Klei`）验证真实 `DataDumper` 编码 `modindex`（含嵌套 `temp_config_options`）、`modindex_dev`（覆盖 `AppVersionDevPatch` 有效分支规则）、`-persistent_storage_root` 以及专用服无 owner 标准路径优先于客户端数字 `<account_id>/` 目录。验证 `-force_enable_mods`、`modsettings.lua`、临时启用项、非当前账号与多非账号 owner 歧义均不授予原生权限，覆盖本地、Workshop、重复根与无可确认根 |
| `external_plugin_modinfo` | 合法纯配置与只读 `string.format`/`table.insert` 可解析。假 marker、非法 id、缺/假 `client_only_mod`（客户端原生）、`"\x1bLua"` 字节码、内存超限、无法被 `pcall` 吞掉的指令超限及引用 `TheNet` 等引擎全局被拒绝。用测试目录哨兵验证无 `loadfile`、`dofile`、模块加载和文件副作用 |
| `external_plugin_discovery`、`external_discover_gate` | 用 `.dll`、`.dylib`、`.so` 分别构造当前平台的 0/1/2 个候选（macOS 额外覆盖 `.dylib` + `.so` 并存计 2 个候选），其他扩展名为噪声。断言 `ambiguous_module`、无原生注册、无 Lua 准入且 `plugins_lua_only == 0`。根无入口为 `no_entry`。有旧容器且有合法根入口时只加载根入口，警告一次。覆盖严格根内检查（含绝对路径、`../escape`、盘符相对路径、Windows `\\?\` 句柄归一化及根内/越界符号链接全部拒绝） |
| `plugin_dynamic_loader` | 构建不导入 `Injector` 的最小测试 `MODULE` 验证 `.ext` 文件名可不同于 stem 且预 init 失败正常关闭句柄；在进程内验证 `PluginHost` 登记窗口五类暂存与回滚（内置候选、`a.b` 与 `a_b` 争用反转输入顺序仍得同一赢家；manifest id 不符、重复/零次注册、键冲突、返回 `false` 或抛异常时无 host entry、schema、service、export 或 provider 残留；保留内置 `load_directory` 原 `duplicate_stem` 行为） |
| `external_pack_lua_io`（新增目标 `test_external_pack_lua_io`） | 沿用 `test_injector_file_hijack_host` 动态加载 `$<TARGET_FILE:luajit-5.1>` 模式，加载真实 `Injector` + `plugin_core_vm` 绑定：验证 `InitializeModEnvironment` 每 `lua_State` 单次消费门闩、`private_root` 建表闭包不出现在公开 `GameInjector` 表、未建表新 state / `worldgen` 状态拒绝访问、`DS_LUAJIT_external_pack_root` 四元组与 `DS_LUAJIT_pack_readfile` 的 `(nil, reason)` 精确多返回值、重建表撤销权限、以及读 `modinfo.lua` 命中已审核缓存不二次执行清单 |
| `plugin_discover_external`、`plugin_package_load`、`plugin_host_lua`、`plugin_package_identity` | 使用真实 `package_load` 与 `host.lua` 读取文本 fixture 执行 `plugin_main.lua` 与嵌套 `modimport`；根 `modmain.lua` 哨兵不被 host 触发，host 禁用则 face 执行零次；外部插件 `when(ctx)` 与 `load(ctx)` 均拿不到 `injector/mod_env/controller`；省略旧版 DS/RoG/三角色字段的外部清单可通过；覆盖期望 id 不符、编译错误、无 Lua face、导出缺失与诊断隔离；`plugin_package_identity` 校验 C 内置预留常量表与 `Mod/plugins/init.lua`（含 3 个 flat face）及各内置清单一致 |

构建生产绑定、LuaJIT 运行时和直接相关测试目标，CTest 通过 `LUA_BIN=$<TARGET_FILE:luajit-5.1>` 固定使用该构建的解释器。

```bash
cmake --build builds/ninja-multi-vcpkg --config RelWithDebInfo --target \
  luajit-5.1 plugin_core_vm test_dynamic_plugin_loader test_enabled_dst_mods \
  test_external_plugin_modinfo test_external_plugin_discovery \
  test_external_discover_gate test_external_pack_lua_io
ctest --test-dir builds/ninja-multi-vcpkg -C RelWithDebInfo --no-tests=error \
  -R '^(enabled_dst_mods|external_plugin_modinfo|external_plugin_discovery|external_discover_gate|plugin_dynamic_loader|external_pack_lua_io|plugin_discover_external|plugin_package_load|plugin_host_lua|plugin_option_bake|plugin_option_bake_check|plugin_package_identity)$'
```

### 5.1 生产整链验收

先执行 `cmake --install` 将构建产物（`Injector`、`plugin_core_vm`、内置插件与 `deps`，前提 `Mod/signatures_*.json` 已就绪）部署到 `Mod/`。扩展专用服和客户端 smoke harness：新增真实 `modoverrides.lua` 与客户端 `client_save/modindex`（及 `AppVersionDevPatch=1` 下的 `modindex_dev`）档案写入器，**严禁使用 `-force_enable_mods`**；由 harness 从 `tests/fixtures/external_pack_mod/` 模板按场景生成对应 `client_only_mod` 角色和是否带真实测试原生模块的临时 mod 目录（含独立 `modmain.lua`、`plugin_main.lua`、`scripts/` 及三个互不干扰的执行计数）。启用、禁用、host 门控各用独立会话，构建或发现日志不能充当入口执行证据。

| 场景 | 必须通过的断言 |
|---|---|
| 客户端普通启用（`client_only_mod = true`）、专用服正常 override（`client_only_mod = false`） | 无启用覆盖变量、无 `-force_enable_mods`。覆盖本地和 Workshop 根。正常双 face 的原生入口在 `EarlyNative` 执行一次，DST 入口执行一次，Lua face 及其 `modimport` 各执行一次。安装方使用实际 `GameInjector` 导出取得文件，Lua face 在隔离环境内执行。禁用重启后三个执行计数均为零，外部导出拒绝该 mod |
| 游戏启用、Lua host 禁用 | DST 入口执行一次，Lua face 和 `modimport` 执行零次。检查 host 门控结果 |
| 联机客户端实际选择共享 mod（`all_clients_require_mod = true`） | Lua-only 根变体正常执行一次；带当前平台原生模块的未获启动授权变体不映射模块，也不注册 Lua face |
| 归一化冲突与 jail 回归 | 外部碰撞输家的原生与 Lua face 均不执行。真实 `DS_LUAJIT_pack_readfile` 对未准入、根内绝对路径和符号链接返回 nil，`DS_LUAJIT_readfile_abs` 仍能读内置根并拒绝外部路径 |

验收记录分别标明客户端、专用服以及运行平台。在真机验收任务中显式开启强制游戏门控（缺少游戏、Steam 或 Workshop fixture 时直接判失败，禁止按 `SKIP` 退出码 `0` 静默通过）。

在 `tests/CMakeLists.txt` 为扩展后的 harness 注册 `plugin_external_pack_server` 与 `plugin_external_pack_client`（构建期附带链接 `Injector` 的真实外部测试插件 `MODULE`）。配置好本地游戏、Steam 和 Workshop fixture 后按顺序执行部署与整链测试：

```bash
cmake --install builds/ninja-multi-vcpkg --config RelWithDebInfo
DS_REQUIRE_GAME=1 LG_REQUIRE_GAME=1 LC_REQUIRE_GAME=1 \
  ctest --test-dir builds/ninja-multi-vcpkg -C RelWithDebInfo --no-tests=error \
  -R '^plugin_external_pack_(server|client)$'
```

---

## 6. 文档 / CHANGELOG

| 文件 | 改动 |
|---|---|
| `docs/plugin-system.md` 第一个 `## 14`（`:993-1045`）及后续重号标题 | 写明单插件根布局、纯清单约束、`plugin_main.lua` 与 DST 入口的职责、各阶段启用来源（排除 `modsettings.lua` / `-force_enable_mods` 原生权限）、客户端共享 mod 的支持边界、两个 face 共用的身份和去重规则，并修正 `:1050` 重号章节编号 |
| `docs/plugin-system.md:337-340` | “external pack faces” 措辞改为“内建 fixture（`plugin_dummy`）的 marker 用法”，说明 marker 不携带身份 |
| `docs/superpowers/specs/2026-08-08-external-plugin-discovery-design.md` | 头部加 `Superseded in part by 2026-11-26 plan`；§5/§5.1/§9 标注失效点（容器布局、"Variant B 用 mod 根"变成唯一形态） |
| `docs/superpowers/plans/2026-11-26-external-pack-single-plugin.md` | 本文件 |
| 中英文 CHANGELOG 未发布段 | 记录单插件根布局、新 Lua 入口与读 API。旧包迁移需统一 `plugin_id`，移动原生模块与 Lua face，并通过玩家档案或 shard 配置启用 |

---

## 7. 分片（每片独立可构建并通过本片单测；S1–S3 合并切换运行期语义）

| 片 | 内容 | 完成判据 |
|---|---|---|
| S1 | C 启动档案解析、无状态根映射、严格根内检查、受限清单解析与缓存、内置身份常量表及 `PluginHost` 登记窗口五类暂存回滚；迁移 CMake 源文件与测试名，扩展 `check_plugin_package_identity.py` | `enabled_dst_mods`、`external_plugin_modinfo`、`external_plugin_discovery`、`external_discover_gate`、`plugin_dynamic_loader`、`plugin_package_identity` 通过 |
| S2 | `Injector` 跨 DSO 只读/建表导出、`GameLuaContext` 每 `lua_State` 单次交接门闩与 `private_root` 建表闭包、`GameInjector` 两个精确多返回值读导出及 `test_external_pack_lua_io` | 构建 `luajit-5.1`、`plugin_core_vm` 与 `test_external_pack_lua_io`，`external_pack_lua_io` 通过 |
| S3 | `luajit_env_bootstrap.lua`、`modmain.lua`、`discover_external.lua`、`package_load.lua`、`host.lua` 接入独立 face 与 `when` 隔离；迁移三个 Lua spec、模板 fixture 与 §5.1 整链 harness | `LUA_BIN` 绑定构建产物下 `plugin_discover_external`、`plugin_package_load`、`plugin_host_lua`、`plugin_option_bake`、`plugin_option_bake_check` 通过；真机环境下 §5.1 通过 |
| S4 | 文档、重号章节修复、CHANGELOG 与 fixture README 定稿 | 完成 §5 显式 CTest 列表，记录 §5.1 的客户端、专用服和平台结果 |

S2 消费 S1 的 `Injector` 导出。S3 消费 S2 的每 state 建表闭包与读导出。S1 与 S2 不单独对外发布（避免 C 与 Lua 布局切半），运行期发布与回滚均以 S1–S4 合并为单位，保留内置树原有打包与加载流程。

---

## 8. 风险与回滚

| 风险 | 影响 | 处置 |
|---|---|---|
| 旧容器包升级 | 根 `modmain.lua` 仍由游戏执行，原嵌套 face 和原生模块不再加载 | 记录 `legacy_container_layout`，按 §6 提供迁移说明 |
| 玩家切换档案、切换 shard 或运行中才启用原生包 | 新配置可能与进程启动状态不同 | 以启动登记为原生授权，Lua 按本轮实际名单重新建表。更改原生选择后重启 |
| 原始 id 或归一化 stem 碰撞 | 输家的两个 face 均被拒绝 | 记录冲突键与赢家，按 §2.3 仲裁 |
| 新 Lua 与旧 `core.vm` 混装 | 一个或两个导出可能不存在 | 记录一次 `no_pack_io` 并跳过外部 Lua 发现 |
| 回滚 | 根布局与旧容器布局分别对应不同版本 | 回滚 S1–S4 时一并恢复 Lua、DLL 和 fixture 的旧版本 |

---

## 9. 已确认事项（2026-11-26）

1. **模块命名**：采用 D2 —— mod 根下**当前平台扩展名**的 `plugin_*.<ext>` 恰好一个，多则不加载（`ambiguous_module`）。**不**要求文件名等于 `plugin_<归一化 id>.<ext>`。
2. **`plugin_id_is_safe` 字符集**：只禁 `/ \ : ..`、空白、控制字符、超长（≤96 字节）；不强制 `^[a-z0-9_]+(\.[a-z0-9_]+)*$`，保留未来非 ASCII id。
3. **包 id**：全局删除（D11）——唯一身份是插件 id。`plugin_id` 字段保留在外部 mod 根 modinfo 上，但语义就是该插件的 id；`luajit_plugin_pack` 退化为纯 opt-in/信任标记。

§10 的审查结果已纳入下表所列契约和验收。

## 10. 审查落实索引

| 审查项 | 正文 | 验收 |
|---|---|---|
| 启用与安装根 | §2.1、§2.2、§4.1 | 有效分支 `modindex`/`modindex_dev`、专用服标准路径优先、UTF-8/exe 相对 Workshop 根、拒绝 `-force_enable_mods` 原生权限、联机共享包 |
| 根入口重复执行与隔离 | §2.2、D6、D10、§4.3 | 运行一次、host 禁用运行零次、`modimport`、`when`/`load` 双阶段剥离 `injector`、放宽外部旧兼容字段 |
| 两个 face 的身份与去重 | §2.3、§4.1、§4.5 | C 常量预留 + `plugin_package_identity`、内置冲突、归一化冲突、`PluginHost` 五类暂存回滚、macOS 双扩展名歧义 |
| 清单、跨 DSO 与读接口权限 | §4.1、§4.2 | `Injector` 单一持有、每 `lua_State` 准入表与单次交接门闩、拒绝字节码与 `pcall` 吞预算、缓存清单字节、禁符号链接与 `\\?\` 句柄校验 |
| 生产绑定与验收 | §4.4、§5、§5.1、§7 | `LUA_BIN` 绑定、`external_pack_lua_io`、`cmake --install` 部署、场景化模板 fixture 与 `*_REQUIRE_GAME=1` 防静默跳过 |

