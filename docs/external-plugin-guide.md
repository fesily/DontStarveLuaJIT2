# 外部插件（external plugin pack）开发指南

**适用版本：** 2026-11-26 起的「一个 mod 目录 = 一个插件」模型  
**规范来源：** `docs/superpowers/plans/2026-11-26-external-pack-single-plugin.md`、`docs/plugin-system.md` §14

本文面向**第三方 mod 作者**：怎样把一个普通 DST mod 变成一个同时提供原生插件和/或 Lua 插件的
外部插件包，以及哪些行为由本运行时保证、哪些会被拒绝。

---

## 1. 一句话模型

外部 mod 的**根目录就是插件包根**。根 `modinfo.lua` 用 `luajit_plugin_pack = true` 对运行时
opt-in，并用 `plugin_id` 声明**插件自己的唯一身份**。没有“包 id”，也没有容器层级；
`<mod>/plugins/` 不参与发现。

```text
mods/<你的mod>/
  modinfo.lua                     -- 必需：引擎字段 + marker + plugin_id（插件清单）
  modmain.lua                     -- 可选：DST 游戏入口（游戏执行，不是插件入口）
  plugin_main.lua                 -- 可选：Lua 插件面（在拥有者 env 注册时由运行时钩子执行）
  plugin_<任意名>.<dll|so|dylib>  -- 可选：原生插件（当前平台最多 1 个）
  scripts/                        -- 可选：Lua 插件面自己的 modimport 根
```

一个 mod 最多同时提供同一插件的**两个面**：原生（模块）与 Lua（`plugin_main.lua`）。两个面
共用 `modinfo.lua` 里声明的同一个 `plugin_id`，由顶层 `phases` 决定各自在哪些阶段执行
（缺省 `AfterModMain`）；原生模块在它自己的第一个 native 阶段才被映射，Lua 面在同阶段的
原生面之后执行（详见 §3）。

---

## 2. 最小可用包

### 2.1 Lua-only（推荐先从这里开始）

`modinfo.lua`

```lua
-- 普通 DST 清单字段（引擎要求）
name = "My Pack"
description = "Example external plugin pack"
author = "you"
version = "1.0.0"
api_version = 10
dst_compatible = true
dont_starve_compatible = false
reign_of_giants_compatible = false
client_only_mod = false        -- 客户端原生需要 true；纯 Lua 面不受此限制
server_only_mod = false
all_clients_require_mod = false
priority = 2e53

-- 外部插件 opt-in：marker 只表示“这是一个插件”，不携带身份
luajit_plugin_pack = true
plugin_id = "vendor.feature"   -- 插件唯一身份，见 §5 字符集

-- 可选字段（从根清单读取）
-- when / can_load                     -- 宿主在加载前门控
-- configuration_options = { ... }     -- 选项规则见 docs/plugin-system.md §5
-- 外部包和其它包进入同一张阶段表：
--   phases      决定两个面在哪些阶段执行；缺省 AfterModMain。纯 Lua 面可写
--               "AfterLuaBridge"（更早，此时还没有本 mod 的 owner env）或 "AfterModMain"。
--   depends / soft_depends / conflicts  参与全包排序（顶层 id 空间）。
-- when = function(ctx) return TheWorld ~= nil and TheWorld.ismastersim end
```

`plugin_main.lua`（Lua 插件面）

```lua
-- 宿主在本 state 的阶段分发中执行：AfterLuaBridge 时没有 owner env（用桥接环境）；
-- AfterModMain 时用本 mod 已注册的 owner env，每个 modmain 状态执行一次。
-- 这里只返回/定义插件体；when / phases / depends / configuration_options 全部来自
-- 根 modinfo.lua（host 字段），不要在这个文件里定义。print 等引擎函数可用；
-- GameInjector / GameLuaInjector 由宿主显式授予（本 env 的 raw 全局，且 when/can_load
-- 的 ctx 也有），但本运行时的 mod_env / controller 被剥离；根 modinfo.lua 才进受限沙箱
-- （无 print/io/os）。不要在这里做 DST 的 AddGamePostInit（那是 modmain 的职责）。
modimport("scripts/extra")   -- 相对于**本包根**解析
```

`modmain.lua`（DST 入口，可选）

```lua
-- 由游戏执行（每次 mod 脚本装载一次）；不会被运行时钩子执行。
print("[my pack] dst modmain")
```

`scripts/extra.lua`

```lua
print("[my pack] import")
```

### 2.2 原生插件

`modinfo.lua` 同上（客户端原生需 `client_only_mod = true`），根目录放**恰好一个**当前平台的模块：

```text
mods/MyPack/plugin_myfeature.so      -- Linux
mods/MyPack/plugin_myfeature.dll     -- Windows
mods/MyPack/plugin_myfeature.dylib   -- macOS（macOS 同时识别 .dylib 与 .so）
```

规则：

- 文件名不必等于 `plugin_id`，但前缀必须是 `plugin_`；其它扩展名一律忽略。
- 根目录当前平台候选 **0 个** = Lua-only；**1 个** = 原生（可另附 Lua 面）；**≥2 个** =
  `ambiguous_module`，两个面都被拒绝。
- 原生模块只能读取**根目录**里的文件；不允许符号链接/重解析点。

身份与两个面共用的字段都在根 `modinfo.lua` 顶层（模块自己不带身份）；`native`
只写没有 Lua 对应物的东西：

```lua
luajit_plugin_pack = true
plugin_id = "vendor.feature"
version = "1.0.0"
-- 阶段与面：
--   字符串 "EarlyNative" / "AfterLuaBridge" / "AfterModMain" 选中哪个面：
--     EarlyNative 只选原生；其余阶段优先 Lua 面，没有 Lua 入口时选原生。
--   显式表可以给每个面单独指定：
--     phases = { { phase = "AfterLuaBridge", native = true },
--                { phase = "AfterModMain", native = true, lua = true } }
--   原生面可以从任一 state 阶段开始（晚加载）：先映射模块，再跑该阶段回调。
phases = { "EarlyNative", "AfterModMain" }
priority = 10                                -- 一个数，两个面同一顺序
requires = { is_client = true }                      -- 声明式闸门（仅 is_client / has_luajit）
configuration_options = { … }                -- 行上的 host_gate 就是原生面的闸门

native = {
    depends = {},                -- 原生 id 空间（顶层 depends 是 Lua id 空间）
    requires_services = {},
}
```

最小 C++ 模块（只导出两个符号，只提供行为）：

```cpp
#include "core/PluginModuleAbi.hpp"
#include "core/PluginHost.hpp"

namespace {
struct MyPlugin final : ds::plugin::IPlugin {
    bool can_load(const ds::plugin::PluginContext &) const override { return true; }
    void load(ds::plugin::PluginContext &) override { /* 初始化钩子等 */ }
    void unload(ds::plugin::PluginContext &) override {}
};
MyPlugin g_plugin;
} // namespace

DS_PLUGIN_MODULE_EXPORT const char *ds_plugin_module_abi_version() {
    return DS_PLUGIN_ABI_VERSION;   // "3"；缺失或不符 → abi_mismatch，init 不执行
}

DS_PLUGIN_MODULE_EXPORT bool ds_plugin_module_init(ds::plugin::PluginHost *host) {
    if (host == nullptr) return false;
    host->register_plugin(&g_plugin);
    return true;   // 恰好 1 个 IPlugin；0 个、多于 1 个或键冲突都会整体回滚
}
```

原生登记是一个全有或全无的事务：恰好提交 1 个 `IPlugin`，service /
GameInjector export / signature provider 无键冲突，且每个声明了 native 面的 state 阶段都注册了
`register_lua_phase_callback`，才会发布；投影 id 不在计划里时窗口根本
不打开（`registration_rejected`），`ds_plugin_module_init` 不执行；
失败时全部回滚（进入过 `ds_plugin_module_init` 的模块保持映射，不会 `dlclose`）。

---

## 3. 两个入口的执行语义

| 入口 | 谁执行 | 次数 |
|---|---|---|
| `modmain.lua` | DST 游戏 | 每个 mod 脚本装载状态一次（专用服一次启动会有前端/脚本状态 + shard 状态两次） |
| `plugin_main.lua` | C++ 宿主的阶段分发 | 每个 `lua_State` 的每个声明阶段一次（阶段锁存）；`when`/`can_load` 为假时**零次** |
| 原生 `register_lua_phase_callback` | C++ 宿主的阶段分发 | 每个 `lua_State` 的每个声明 native 阶段一次，先于同包同阶段的 Lua 面 |
| `scripts/**.lua` | 你的 `plugin_main.lua` 通过 `modimport` | 由你控制；每个面执行一次时通常一次 |

- `plugin_main.lua` **不会**被 DST 执行；`modmain.lua` **不会**被宿主执行（宿主只按阶段表
  跑 `plugin_main.lua` 和模块回调）。两个入口可以并存，各自执行各自的次数。
- 没有本 mod modmain 的状态（`worldgen`、前端状态）不派发 `AfterModMain`：那里没有 owner
  env，`AfterModMain` 的两个面都不执行；显式声明 `AfterLuaBridge` 的面仍在该状态执行
  （父环境是桥接环境）。
- Lua 面在隔离环境中执行：`external = true`。`when`/`can_load`/`load` 三个阶段都能拿到
  宿主**显式授予**的 `injector`/`game_lua_injector`（`plugin_main.lua` 的 env 里是
  `GameInjector`/`GameLuaInjector` raw 全局），但拿不到本运行时的 `mod_env`/`controller`。
  包 env 的父在 `AfterModMain` 是**拥有者 mod 的 env**（DST 已创建全部 env 并完成
  共享 `declared` 授权，宿主在安装器 `_M:Main` 里一次派发），在 `AfterLuaBridge` 是框架环境，
  因此 `GLOBAL` 就是那份共享 proxy，`GLOBAL.rawget`/
  `rawget(GLOBAL, …)`/`rawset` 与宿主一致，且不拿 `luajit.registry`。注入器两表只作为
  本 env 的 raw 全局（以及 `when`/`can_load` 的 ctx 字段）；父 env 对这两个名字的查找被屏蔽，
  `GLOBAL.GameInjector` 仅 installer 面（本 mod 自己的插件）可用。
- 授予是整张原生桥（`GameInjector` 含 `DS_LUAJIT_readfile_abs`、VM 切换等）：外部包等同于
  被信任的第三方代码，启用前请自行确认作者与内容。
- 包内相对文件请用 `modimport("scripts/xxx")`（自动去掉 `.lua`、相对包根）：它经注入器的
  `pack_readfile` 按包内相对路径读取（root identity 钉扎，`modinfo.lua` 返回审核时的字节）。
  不要在包 env 里拼 `MODROOT` 或绝对路径做文件 IO：`MODROOT` 只是包根的显示字符串，而引擎的
  `kleiloadlua` 只解析 `../mods/<目录名>/…` 形式的虚拟路径，绝对路径会被 `[Mods] refused path` 拒绝。

---

## 4. 启用与授权（两个独立闸门）

| 角色 | 谁决定 | 规则 |
|---|---|---|
| 原生（EarlyNative） | **启动档案**，不是游戏内名单 | 客户端：当前 Steam 账号的 `<client_save>/modindex(_dev)` 里 `enabled = true`，且根清单 `client_only_mod = true`。专用服：`modoverrides.lua` 里 `enabled = true`（档案选择顺序见下） |
| Lua 面 | 游戏本轮**实际选择** | `ModManager.mods` 中经 `KnownModIndex:IsModCompatibleWithMode` 过滤后的 mod；发现只登记候选，Lua 面在拥有者 env 注册时加载 |

要点：

- `modsettings.lua` 的 `ForceEnableMod`、运行期 `-force_enable_mods`、游戏内临时启用
  **不会**授予进程内原生执行权限；启用原生包后必须重启游戏。
- 客户端 `client_only_mod` 只约束**原生**面；`all_clients_require_mod` 的共享 mod
  可以只提供 Lua 面。
- 专用服档案选择：显式 `-ownerdir` → 标准 `<conf_dir>/<cluster>/<shard>/modoverrides.lua`
  → `<conf_dir>/<cluster>/modoverrides.lua` → 唯一一个非数字账号 owner 目录；
  数字账号目录永远不算专用服 owner，多个命中记 `ambiguous_owner` 并跳过原生。
- `modindex` 使用真实 Klei 持久化格式，条目在 `known_mods` 下；运行时同时支持
  `modindex` 与 `modindex_dev`（由 `AppVersionDevPatch` / 引擎 dev 分支决定）。
  引擎 dev 分支探测（`core.vm.build_type`）只在 Windows 实现；Linux/macOS 只看
  `AppVersionDevPatch`，读不到引擎分支时就按 release `modindex` 处理。
- 专用服上的**主机内 listen server**（单进程同时跑客户端与主机）只建一份进程级原生
  准入记录；客户端身份要求 `client_only_mod = true`，因此这类原生包在 listen server
  上不会被加载。需要原生面时使用独立客户端进程 + 专用服进程。

---

## 5. 身份、去重与清单沙箱

### 5.1 `plugin_id`

- 非空、≤96 字节、合法 UTF-8；
- 禁止 `/`、`\`、`:`、`..`、空白与控制字符；允许合法非 ASCII（`Ünïcode.插件`）；
- 归一化 stem 由运行时计算：每个非 `[A-Za-z0-9_]` 字节替换为 `_`（`vendor.feature` → `vendor_feature`）。

### 5.2 去重

候选按 mod 名字节序处理。以下身份被预留，命中任一即 `duplicate_stem`，**两个面都拒绝**：

- 内置插件 id 与目录 stem（`core.vm`、`debug.dummy`、`network.rpc`、`jit.tailcall` …）；
- 本进程已成功发布的其它外部原生插件的 `plugin_id` 与 stem。

同一个原生命名空间里先到先得；运行期移除已准入的原生模块不会把包重新归类为 Lua-only
（会记 `native_module_missing`，需要改布局后重启）。

### 5.3 清单沙箱

根 `modinfo.lua` 在独立的受限 PUC Lua 5.1 状态里执行一次：

- 有内存与指令预算；**不提供** `_G`、`package`、`io`、`os`、`debug`、`coroutine`、
  `load*`、`dofile`、`pcall`/`xpcall`、`collectgarbage`、`newproxy`、`string.dump`；
- 只提供 `folder_name`、`locale`、`ChooseTranslationTable` 与纯函数
  （`tostring`/`tonumber`/`type`/`ipairs`/`pairs`/`next`/`select`/`unpack`、
  浅拷贝只读 `string`（去 `dump`）/`table`/`math`）；
- 因此清单**不能**引用 `TheNet`、`TheWorld` 等引擎运行期全局；一旦引用即解析失败、资格关闭。
- 清单不能产生文件副作用（`io`/`dofile` 不可用）。
- 拒绝以 `"\x1bLua"` 开头的字节码文件，单文件上限 1 MiB。

启动准入会把你清单的**已审核字节**缓存起来：`pack_readfile("modinfo.lua")` 返回审核时的字节，
即使磁盘内容被改也直到下一次准入重建（通常重启）才变化。运行时的 Lua 面加载器则用引擎
`kleiloadlua` 读包根文件（与 DST 自己加载该 mod 的权限相同）：准入决定谁能执行，不替代这次读取。

---

## 6. 读取 API（Lua 侧）

本 mod 的脚本与**外部包的 Lua 面**都能拿到它们（`GameInjector` 表上的函数；外部包的
`GameInjector` 由宿主显式授予，见 §3 的隔离说明）。安装完成后共享表里的
`InitializeModEnvironment`/`GetFunctionEnvironment` 会被移除（安装者在自己的 mod env 里留私有
副本），因此外部包拿不到返回私有 root/真实 registry 的入口：

```lua
local root, plugin_id, stem, has_lua_face = GameInjector.DS_LUAJIT_external_pack_root(modname)
-- 拒绝时: nil, reason

local source, reason = GameInjector.DS_LUAJIT_pack_readfile(modname, "scripts/extra.lua")
-- 拒绝时: nil, reason
```

- 两个 API 只查**本进程的启动计划**（`PluginHost::package_for_owner`）：未在本轮启动准入的 mod 一律 `not_admitted`；模块/入口文件的读取由 core.vm 自己完成，同样按计划里的 root identity 每次复核。
- `relpath` 是包内相对路径（`/` 分隔）：绝对路径、盘符路径、`..`、反斜杠、NUL 一律拒绝。
- 根内任何符号链接/重解析点都被拒绝（POSIX `O_NOFOLLOW`，Windows 句柄归一化后比较路径前缀）。
- `pack_readfile(modname, "modinfo.lua")` 返回**已审核字节**，永远不会重新执行清单。
- 运行时的 Lua 面完全由 core.vm 的 runner 读取：`plugin_main.lua` 与嵌套 `modimport`
  走与 `pack_readfile` 相同的受控读取（计划里的 root identity + 包内相对路径 + 二进制
  chunk 拒绝）；`pack_readfile` 保留给需要读取同一份字节的调用方。
- 单次读取上限 1 MiB。

`pack_readfile` / `pack_root` 直接返回的 `reason`：

| reason | 含义 |
|---|---|
| `not_admitted` | 该 mod 不在本轮启动计划（未启用/被拒/身份冲突） |
| `bad_args` | 参数不是字符串 |
| `rejected_path` | 路径越界/绝对/盘符/`..`/反斜杠/ADS 冒号 |
| `symlink_rejected` | 根或根内任一组件是符号链接/重解析点 |
| `root_replaced` | 准入后根目录对象被替换（device/inode 或卷序列号不符） |
| `not_found` | 文件不存在 |
| `not_regular` | 目标不是普通文件（目录、FIFO、设备） |

| `too_large` | 超过 1 MiB |
| `root_open_failed` / `root_unverifiable` / `not_a_directory` | 根或路径组件不可确认（被替换/权限） |
| `open_failed` / `stat_failed` / `read_failed` | 底层打开/读取失败（原因随附） |

以下原因出现在**准入日志 / 准入报告**（`[plugin-discover] skip … reason=…`、
`admission bound=…` 的 `skipped` 列表、或 `pack_root` 最终落到 `not_admitted`）：

| 准入原因 | 含义 |
|---|---|
| `root:no_root` / `root:ambiguous_root` / `root:unsafe_name` | 根映射失败 |
| `modinfo:<err>` / `no_luajit_plugin_pack` / `unsafe_plugin_id` | 根清单不可审核或 marker/id 不合法 |
| `client_only_required` | 客户端原生要求根清单 `client_only_mod = true` |
| `ambiguous_module` | 根目录当前平台模块 ≥ 2 个 |
| `module_rejected:<file>: <reason>` | 根目录里某个 `plugin_*` 不是可验证的普通文件（符号链接/目录/FIFO/根被替换）：**整个包**拒绝，不回落到 Lua 面 |
| `native_not_admitted` | 原生模块存在，但启动档案没有授权它 |
| `native_module_missing` | 本进程已准入过原生，运行期模块消失（不回落 Lua-only） |
| `plugin_id_mismatch` | 根清单 `plugin_id` 与启动原生记录不一致 |
| `duplicate_stem` | id 或归一化 stem 与内置/已发布原生冲突 |
| `no_entry` | 既无 `plugin_main.lua` 也无被准入的原生模块 |
| `no_pack_io` | 当前 core.vm 没有外部读取导出（新旧混装）：整个外部 Lua 面跳过 |

---

## 7. 从旧容器布局迁移

旧布局（不再支持）：

```text
mods/MyPack/
  modinfo.lua              -- 被当作“包 id”
  plugins/plugin_foo/
    plugin_foo.dll
    modinfo.lua            -- 面自己的 plugin_id
    modmain.lua
```

新布局（一个目录一个插件）：

1. 决定**一个** `plugin_id`（旧包 id 或旧面 id 之一），保留在根 `modinfo.lua`；
2. 把选定的原生模块移到根目录并改名为 `plugin_<任意名>.<ext>`（当前平台只留 1 个；
   其它平台的二进制可以留在包里，运行时会忽略）；
3. 把旧 `plugins/plugin_foo/modmain.lua` 的内容移到根 `plugin_main.lua`（它是 Lua 面，
   不是 DST 入口）；旧 `plugins/plugin_foo/scripts/` 合并到根 `scripts/`；
4. 根 `modmain.lua`（若有）保持为 DST 入口；两个入口可以并存；
5. 每个 mod 只能在根提供**一个**插件；确实有多个插件时，拆成多个 mod 目录。

旧的 `<mod>/plugins/` 内容会被忽略，并在发现时记一次
`legacy_container_layout` 警告。启用状态是玩家档案/shard 配置的一部分：迁移后让玩家
重新确认启用（或由服主更新 `modoverrides.lua`），原生面需要重启。

---

## 8. 调试与自检

日志关键字（stderr，默认 `log_level=err` 时也可能出现）：

```text
[plugin-discover] role=client|server mods_seen=N
[plugin-discover] accept mod=<name> plugin_id=<id> module=<path>
[plugin-discover] skip mod=<name> reason=<reason>
[plugin-discover] warn mod=<name> reason=legacy_container_layout ...
[luajit][plugin-discover] admission bound=N lua_only=N native=N
[luajit][plugin-discover] register mod=<name> plugin_id=<id> stem=<stem>
[luajit][plugin-discover] skip <name> plugin_id=<id> reason=<reason>
```

排查顺序：

1. **根映射**：mod 是否在 `<game>/mods/<name>` 或 Workshop content 根下？名字是否含非法字符？
2. **档案**：客户端当前账号的 `client_save/modindex(_dev)` 是否有该条目且 `enabled=true`？
   专用服选中的 `modoverrides.lua` 是否正确？（`-force_enable_mods` 不算授权）
3. **清单**：根 `modinfo.lua` 是否在沙箱中能跑完？`plugin_id` 是否合法、`version` 是否非空？
   原生包是否声明了 `native = { phases = "EarlyNative", … }`？（缺 native 表 → `modinfo:missing_native`）
4. **模块数**：当前平台根目录是否为 0 或 1 个 `plugin_*.<ext>`？
5. **身份**：是否与内置插件或其他已发布外部插件撞 id/stem？
6. **Lua 面**：`plugin_main.lua` 是否存在、`when` 是否为真、host 选项是否关闭？
   `plugin_main.lua` 自身报错只会让该 face 失败，不影响其它包。

真机整链自检（Linux/WSL，需要本地 DST 安装）：

```bash
cmake --install builds/ninja-multi-vcpkg --config RelWithDebInfo
python3 tools/deploy_mod.py \
  --target "$HOME/.steam/steam/steamapps/common/Don't Starve Together/mods/DontStarveLuaJit2" \
  --no-shell

DS_REQUIRE_GAME=1 LG_REQUIRE_GAME=1 LC_REQUIRE_GAME=1 \
  ctest --test-dir builds/ninja-multi-vcpkg -C RelWithDebInfo \
        -R '^plugin_external_pack_(server|client)$'
```

harness 用真实 `modoverrides.lua` / `client_save/modindex(_dev)` 授权（不用
`-force_enable_mods`），按四个 marker 计数：原生一次、DST 入口、Lua face、嵌套
`modimport`；禁用重启后全部为 0。

---

## 9. 禁止事项速查

- ❌ 根目录放 2 个以上当前平台原生模块 → `ambiguous_module`，两个面都拒绝。
- ❌ 原生包缺 `native` 表 / `version` / `plugin_id` → 整包拒绝（`modinfo:*`），模块不映射。
- ❌ 模块不导出 `ds_plugin_module_abi_version` 或返回旧 ABI → `abi_mismatch`，init 不执行。
- ❌ 在清单里访问 `TheNet`/`TheWorld`/`io`/`os`/`pcall` 等 → 清单解析失败。
- ❌ 用 `plugin_id` 之外的目录名另起身份；或让 `<mod>/plugins/` 承载插件。
- ❌ 客户端原生依赖 `-force_enable_mods`/`modsettings.lua`/临时启用 → 不会获得原生权限。
- ❌ 读取根外路径、绝对路径、符号链接 → 一律 `nil, reason`。
- ❌ 依赖 Lua face 在 `worldgen` 执行 → 那个状态没有 owner env，该面的 AfterModMain 记为 `owner_unavailable`。

参考：`docs/plugin-system.md` §14（运行时规则）、`tests/fixtures/external_pack_mod/`
（模板）、`tests/plugin_external_pack/run.py`（真机 harness）。
