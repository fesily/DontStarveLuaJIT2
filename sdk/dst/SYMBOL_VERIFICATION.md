# G1 — DST SDK 游戏符号只读核验对照表（版本化，G2a 落地）

- 工作树: `/home/fesily/orca/workspaces/dontstarveluajit2/native-sdk-symbol-rename`
- 分支/基线: `fesily/native-sdk-symbol-rename` @ `84b43474a3fabbe1d6121d482353604db593b289`
- **G2a 执行裁定（父会话 `msg_ff281120904d`）**: 本轮仅执行 §4 所列 **8 组纯改名**，**严格不改任何函数签名、语义、数值、锚点、ABI 或行为**；`AppVersion::GetBranch(void* self)` 严格保留 `(void* self)` 签名不变，`FrameProfiler::Push()` 严格保留无参签名不变。
- **核实分层**：本表区分「类型/命名空间已核实」与「成员函数原型已核实」；类型/命名空间改名不代表其成员函数原型也已核实。
- 取证方式: 只读 Ghidra MCP REST + 只读 ELF / Mach-O 符号表解析（`readelf`、`llvm-nm`、`llvm-cxxfilt`、Mach-O `LC_SYMTAB` nlist 解析）。**G1 取证阶段未修改任何仓库文件，未修改 Ghidra 数据库**（G2a 仅落地代码改名并保存本表）；全部 Ghidra 请求均为 GET/只读端点（`/search_byte_patterns`、`/get_function_by_address`、`/decompile_function`、`/read_memory`、`/search_strings`、`/list_segments`、`/list_open_programs`、`/get_current_program_info`）。
- 样本解析口径: Android 为编译器导出的 `.dynsym`（无 `.symtab`、无 DWARF）；macOS 为 Mach-O `LC_SYMTAB` 原始 nlist（含局部/全局符号及 N_STAB 源文件路径条目，无 `__DWARF` 段）。不使用 Ghidra 自动推断名、不使用人工标签。

---

## 1. 样本身份与 Ghidra MCP 核验记录（含双样本交叉核对）

### 1.1 Ghidra MCP 可达性与当前数据库身份

| 项目 | 实测值 |
|---|---|
| 服务 | Windows 主机 `http://10.0.0.102:8091`（WSL 侧经 `~/.env` / `dst` profile 配置的 token 访问；认证已开启） |
| 版本 | `GhidraMCP Headless Server v6.0.0-headless`（`/check_connection`: `Connection OK`） |
| 当前打开工程 | 仅 1 个程序：`dst_server_765779`（program path `/dst_server_765779`，ELF `x86:LE:64:default`，gcc，image_base `0x100000`，memory_size `6186547`，function_count `13325`，symbol_count `63358`） |
| 当前目标二进制身份 | 已加载程序内存读取 `.note.gnu.build-id`（`0x100390`..`0x1003b3`）= `f8a0fb2ca6c36a0f98186e6eb3f9f35d9778b76e`；`.comment` 串 = `GCC: (Ubuntu 9.4.0-1ubuntu1~20.04.2) 9.4.0`；`.rodata` 字符串 `765779` @ `0x00565970`；段表 `.text` `0x00140da0`–`0x0053c344`。程序内存区完整、无写操作 |
| 备注 | `executable_path` 指向的 `/C:/Users/fesil/tmp/dst_server_765779` 已不在磁盘，身份以 Ghidra 内已加载内存 + build-id + 编译器串为准；Ghidra 数据库当前未加载任何带符号样本，样本身份由磁盘原始二进制符号表核验（见下） |

### 1.2 带符号样本清单与身份

| 样本 | 路径 | 架构/格式 | 大小 / SHA-256 | 符号来源与数量 | 版本/构建证据 |
|---|---|---|---|---|---|
| **Android 2.3.1 主样本** | `/mnt/c/Users/fesil/Downloads/android_libDontStarve_2.3.1.so` | ELF64 AArch64, ET_DYN, stripped（无 `.symtab`/DWARF） | `17,500,416` bytes / `b02c18ce0825712da334f68779bef6d0981e69fc913c96c1413a454dfdc08a6c` | 编译器 `.dynsym`：30,606 条（`.dynsym` 30607 entries；22,748 个唯一 `_Z` mangled 名）；Build ID `2b27f5950080ad134a70c7efcd0f4d43d967cc43` | 文件名 2.3.1；已导出 `AppVersion::GetConfiguration()` → `"PRODUCTION"` @0x3cc8e8，`GetBranch()` → `"release"` @0x3e846c，`GetPlatform()` → `"Android"` @0x3cd699；`eUsageType` / `GetGLUsage` / `HWBuffer` / `cNetworkComponent` / `RakNet::*` 等全量导出 |
| **Android 2.3.1 交叉核对样本** | `/mnt/c/Users/fesil/.omp/agent/idbs/63481229269e0885-DontStarveTogether_android_internal_test.so/DontStarveTogether_android_internal_test.so` | ELF64 AArch64, stripped | `16,419,072` bytes / `63481229269e0885875708378964de316e795ba33b92edb6537374975c916571` | `.dynsym`；Build ID `16324cdbfa72af6e8ba49df95f24727d1352e1c0` | 其符号 VA（如 `_ZN11IndexBuffer10TargetTypeEv` `0x8f0e70`、`_ZN17cNetworkComponent9Serialize...` `0x6e5210`、`_ZN21cNetworkClientObject214UpdateNetStatsEv` `0x83b540`）与 `3rd/dst/game_decompiler/types_android_2.3.1.hpp` 标注地址逐项相差恒定 `0x100000`（Ghidra image base）；`AppVersion` 同样返回 `release` / `PRODUCTION` / `Android` |
| **旧 macOS i386 样本** | `/mnt/c/Users/fesil/.omp/agent/idbs/919e9a0280c0769a-dontstarve_steam/dontstarve_steam` | Mach-O i386 executable (`0xfeedface`, cputype 7), non-PIE | `8,647,308` bytes / `919e9a0280c0769a254c8b30968ee7878cf6441d9b68f549c49e6bcd4441fb9c` | Mach-O `LC_SYMTAB`：97,089 nlist entries，15,691 个唯一 mangled `__Z` 符号（另有 N_STAB 源文件/编译单元路径条目，无 `__DWARF` 段） | 版本块 `PRODUCTION\0OSX_STEAM\0 181048 \0 646` @0x3afe34；`AppVersion::GetRevisionString()` → `"181048"` @0x257990，`GetBranch()` → `"release"` @0x2579b2，`GetConfiguration()` → `"PRODUCTION"` @0x2579cc，`GetPlatform()` → `"OSX_STEAM"` @0x2579d9 |
| **macOS x64 交叉核对/目标样本（补充）** | `/mnt/c/Users/fesil/.omp/agent/idbs/a324619c58f4d7b8-dontstarve_steam_x86_64.macho/dontstarve_steam_x86_64.macho` | Mach-O x86_64 | `7,798,224` bytes / `a324619c58f4d7b86d0881ef40776aed3d8b0a49260f5e707eed082929bb6f5e` | `LC_SYMTAB` 80,148 entries；`llvm-nm` 19,418 条（8,203 个 `__ZN`） | 版本块 `PRODUCTION\0OSX_STEAM\0 578406 \0 865`；含 `AppVersion`、`FrameProfiler`、`HWBuffer`、`Batcher`、`cEntity`、`EntityLuaProxy`、`debug_getsize`、`luaopen_getsize`、`index2adr`、`luaopen_debug` 符号；**不含** `cNetworkComponent`/`RakNet` 符号（被本地裁剪） |
| 当前 Windows 目标（客户端） | `C:\Program Files (x86)\Steam\steamapps\common\Don't Starve Together\bin64\dontstarve_steam_x64.exe`（WSL: `/mnt/c/...`） | PE32+ x86-64 | `7,239,504` bytes / `863efbabdb4d509c47c038c178ea93e82a620161a5a659b6f5b68134fdf26cf7` | 无符号（PE TimeDateStamp `0x6b29dc29` = `2026-12-22T02:10:49Z`） | 版本相关只读字符串/取址函数：`768999`（`0x140199cd0`）、`752`（`0x140199ce0`）、`release`（`0x140199d00` → `0x1404ef888`）、`NONE`（`0x140199d10`）、`x64`（`0x140199d20`）、`PRODUCTION`（`0x140199d30`）、`WIN32_STEAM`（`0x140199d40`）、`DontStarveTogether`（`0x140199d50`） |
| 当前 Windows 目标（专用服） | `...\bin64\dontstarve_dedicated_server_nullrenderer_x64.exe` | PE32+ x86-64 | `6,590,288` bytes / `cc3e603708299b9ad98ca4bacc4efc3eacc2c0c6d847b5f9f576cbd699c41fab` | 无符号（PE TS `0x6b29dc1e` = `2026-12-22T02:10:38Z`） | 除渲染相关 `HWBuffer::Init`/`~HWBuffer` 外，win.bro 锚点均唯一命中（见 §2 各条） |

### 1.3 双样本交叉核对结论

- **两侧均查到并逐项一致的符号**（Android 2.3.1 `.dynsym` + macOS i386 `LC_SYMTAB`，C++ 解码结果完全一致）：
  `cNetworkClientObject2::UpdateNetStats()`；`cNetworkComponent::Serialize(RakNet::SerializeParameters*)`；`cNetworkComponent::cNetworkComponent()` / `~cNetworkComponent()`；`RakNet::RPC4::Signal(...)`（**参数列表跨平台不同**，见冲突清单）；`RakNet::ReliabilityLayer::InitializeVariables()`；`RakNet::ReliabilityLayer::SendBitStream(...)`（**参数列表跨平台不同**，见冲突清单）；`RakNet::ReliabilityLayer::~ReliabilityLayer()`；`HWBuffer::Init(void const*)`；`HWBuffer::~HWBuffer()`；`HWBuffer` vtable + `IndexBuffer::TargetType()` / `VertexBuffer::TargetType()`；`Batcher::Flush()`；`RakNet::Replica3`（ctor/dtor/vtable）；`RakNet::BitStream`（ctor/布局）；`cEntity`；`EntityLuaProxy`；`eUsageType`（类型名两侧一致；`GetGLUsage(eUsageType)` 在 A 覆盖 9/10/12，在 Mi 覆盖全部 9 值，重叠的 9/10/12 映射一致）；`AppVersion` getters（`GetBranch`/`GetRevisionString`/`GetConfiguration`/`GetPlatform` 等，Android 2.3.1 也导出）。
- **仅 macOS 符号表可读取、Android `.dynsym` 未导出的符号**：`FrameProfiler` 及其 `Push(char const*, char const*, unsigned int)` / `Pop()`（Klei 把 `FrameProfiler` 隐藏；Android `.dynsym` 0 命中）；`_index2adr`；`_Z15luaopen_getsizeP9lua_State`；`_Z13debug_getsizeP9lua_State`；`_luaopen_debug`；macOS 侧符号证明可与 Android 已导出的 `lua_setexecutionerror`、`AppVersion`、`GetGLUsage` 等互校。
- **仅 Android 可读取的补充**：`lua_setexecutionerror` @ `0xc6fc48`（导出 FUNC 60 bytes，`strncpy` 0x1000 + flag 槽语义，与 mac i386 `_lua_setexecutionerror` @ `0x32e348` 同源）；`AppVersion` getters 导出。
- **macOS x64 补充核对**：`FrameProfiler::Push(char const*, char const*, unsigned int)` @ `0x100224a9e`、`Pop()` @ `0x100224cd4`；`HWBuffer::Init(void const*)` @ `0x1001e62c0`；`Batcher::Flush()` @ `0x100167c6c`；`AppVersion::GetRevisionString()` @ `0x100210855` → `"578406"`；`AppVersion::GetBranch()` @ `0x10021086b` → `"release"`；`debug_getsize(lua_State*)` @ `0x100195a98`；`luaopen_getsize(lua_State*)` @ `0x100195be8`；`_index2adr` @ `0x100233bdd`。该样本不是当前最新版（578406/865，对比 Windows 当前 768999/752），仅作跨版本/架构佐证与 imac.bro 签名验证对象。

### 1.4 核验边界与重要发现

1. **macOS 目标样本旧于当前版本**：仅有 r578406/865 的 macOS x64 样本；`DstSdk.imac.bro` 中 `CoreVm::lua_module()` 签名在该样本 0 命中，`CoreVm::register_debug_getsize()` 命中的是 `debug_getsize(lua_State*)` 而非 `luaopen_getsize(lua_State*)`，`CoreVm::macos_version()` 的 `48 8D 05 ?? ?? ?? ?? C3` 在该样本有 105 个候选且当前 `VerifyMacosVersion` 回调直接 `return true`（`src/DontStarveInjector/core/NativeModuleHost.cpp:1364`），按 `Resolution.cpp:144` 多个 distinct targets 会返回 `Ambiguous`；当前源码在 mac x64 样本上实际无法唯一解析。
2. **Windows `CoreVm::build_type` 过滤有风险**：当前 `dontstarve_steam_x64.exe` 上 `48 8B 05 ?? ?? ?? ?? C3` 有 8 个候选，返回 `"release"` 的是 `0x140199d00`（经全局指针槽 `0x1405bd7d0` 读取 `0x1404ef888`）；但 `VerifyReleaseString`（`NativeModuleHost.cpp:1348`）比较的是 `target` 处原始字节是否等于 `release`，对 `48 8B 05` 的指针槽会全部拒绝——需要在后续实现阶段确认/修复过滤逻辑或绑定规则。
3. **Windows `NetworkTick` / `NetworkComponent::Serialize` / `ReliabilityLayer::InitializeVariables` / `NetworkComponentReplica3` 的绑定地址是函数内部探针地址，而非函数入口**：`NetworkComponent::Serialize` @ `0x1400ad07b`（写 `SerializeParameters+0x134 = 3`）；`ReliabilityLayer::InitializeVariables` @ `0x1403b065a`（位于 `0x1403b0620` 起始的函数内部）；`NetworkComponentReplica3[ct]or` @ `0x1400ac949`（位于 `cNetworkComponent` 构造函数 `0x1400ac900` 内部，加载次级 vtable `0x1404d3f00`）；`NetworkTick` 三个地址为函数内立即数/指令槽。当前消费者多数只把它们当 hook/anchor 地址使用，但若按函数指针调用会出问题。
4. **专用服缺少渲染锚点**：`DstSdk.win.bro` 的 `HWBuffer::Init` / `HWBuffer::~HWBuffer` 在当前 `dontstarve_dedicated_server_nullrenderer_x64.exe` 中 0 命中（仅客户端命中），符合无渲染专用服的预期。

---

## 2. 全量核验对照表（基础 + 扩展 SDK 游戏符号）

> 列定义严格对应任务要求：旧名（含 `path:line`）、原始修饰名、解码限定名（含签名）、样本身份及位置、当前目标对应依据、处理结论。  
> 简写：`A` = Android 2.3.1 主样本（`.dynsym`）；`Ai` = Android internal_test 交叉样本；`Mi` = macOS i386 `LC_SYMTAB`；`Mx` = macOS x64 `LC_SYMTAB`；`L` = Ghidra MCP 已加载 Linux 目标 `dst_server_765779`；`W` = 当前 Windows 客户端 `dontstarve_steam_x64.exe`（专用服差异单列）。

### 2.1 类型 / 枚举 / 类 / 命名空间

| 旧名 | 原始修饰名 | 解码限定名（含签名） | 样本身份及位置 | 当前目标对应依据 | 处理结论 |
|---|---|---|---|---|---|
| `eUsageType` + 枚举项 `sdk/dst/DstSdk.bro:6-16` | 类型名出现在 `_Z10GetGLUsage10eUsageType`（A@0x8e99f4；Mi `__Z10GetGLUsage10eUsageType`@0x1c6158；Mx@0x1001e61a0）、`_ZN8HWBufferC2E10eUsageTypejj`（A@0x8e9a7c；Mi@0x1c6260）等 | `enum class eUsageType : unsigned int`；实测 `GetGLUsage` 映射：Mi（旧 macOS i386，9 值全覆盖）9→0x88E4(GL_STATIC_DRAW), 10→0x88E0(GL_STREAM_DRAW), 12→0x88E8(GL_DYNAMIC_DRAW), 17→0x88E5(GL_STATIC_READ), 18→0x88E1(GL_STREAM_READ), 20→0x88E9(GL_DYNAMIC_READ), 33→0x88E6(GL_STATIC_COPY), 34→0x88E2(GL_STREAM_COPY), 36→0x88EA(GL_DYNAMIC_COPY)；A（Android 2.3.1）仅保留/覆盖 9/10/12：9→0x88E4、10→0x88E0、12→0x88E8，与 Mi 重叠项一致 | A `.dynsym` @0x8e99f4（仅 9/10/12 三分支）；Mi LC_SYMTAB @0x1c6158（跳转表 + 0x88xx 常量，完整 9 值）；Mx LC_SYMTAB @0x1001e61a0（符号存在，本次未逐常量展开）。枚举项名本身不在符号表（无 DWARF） | 旧样本 `GetGLUsage` 反汇编给出值→GL 常量映射；当前目标 `HWBuffer` 锚点（W `HWBuffer::Init` @0x14038b8d0、`~HWBuffer` @0x14038b7c0、vtable 0x1404cb9c0/0x1405461c0；L 布局仅 layout 未绑定）验证 `usageType` 偏移 0x14（A 构造函数 `str w1,[x0,#0x14]`、W/linux layout 一致）；无当前目标 `GetGLUsage` 符号/字符串 | **DEFER_CONFLICT**（类型名可保留；但 SDK 四个枚举项值与实测 GL 语义不符：12 应为 DYNAMIC_DRAW、20 应为 DYNAMIC_READ、33 应为 STATIC_COPY、34 应为 STREAM_COPY；见清单 3） |
| `FrameProfiler` 类 `sdk/dst/DstSdk.bro:18` | Mi `__ZN13FrameProfilerC1Ev/D1Ev`、`__ZN4Util10cSingletonI13FrameProfilerE*`；Mx `__ZN13FrameProfilerC1Ev`@0x1002249ec、vtable `__ZTV13FrameProfiler`@0x100402760；A/Ai 未导出 | `FrameProfiler` | Mi LC_SYMTAB（大量 `FrameProfiler::*` 符号）；Mx LC_SYMTAB；A 0 命中（被隐藏） | L 函数 0x44aec0/0x44aee0/0x44aa40 均在 `FrameProfiler` 语义链上（[this+0x20] 标记、TLS 采样栈）；L 字符串 `ToggleFrameProfiler` @0x54b11e；W 字符串 `ToggleFrameProfiler` 附近 + 函数 0x1403d2040/0x1403d2250 | **KEEP_MATCHES** |
| `cNetworkClientObject2` 类 `sdk/dst/DstSdk.bro:24` | A `_ZN21cNetworkClientObject2*`（如 `_ZN21cNetworkClientObject214UpdateNetStatsEv`@0x83b3fc；Ai @0x83b540）；Mi `__ZN21cNetworkClientObject2*`（@0x163e1c） | `cNetworkClientObject2` | A `.dynsym`；Mi LC_SYMTAB；双样本一致 | L 字符串 `cNetworkClientObject2::DeserializeConstruction Failed to read ...` @0x558428–0x558558；W 同组字符串 @0x14050a6a0–0x14050a840；L `UpdateNetStats` 锚点 @0x34c820；W @0x14022ead0 | **KEEP_MATCHES** |
| `CoreVm` 命名空间 `sdk/dst/DstSdk.bro:28` | —（A/Mi/Mx 0 命中） | SDK 逻辑分组命名空间，无游戏符号 | 无 | 无（成员逐项判定） | **KEEP_CUSTOM**（SDK 分组名，非游戏原名；成员逐项见下） |
| `FpsRender` 命名空间 `sdk/dst/DstSdk.bro:36` | —（A/Mi/Mx 0 命中） | SDK 逻辑分组命名空间，无游戏符号 | 无 | 无（成员逐项判定） | **KEEP_CUSTOM**（SDK 分组名） |
| `NetworkComponent` 类 `sdk/dst/DstSdk.bro:41` | A `_ZN17cNetworkComponent*`（C1/C2 @0x6d5fe4、D1 @0x6d60f8、D0 @0x6d64ac、Serialize @0x6d6778、thunk `_ZThn32_`@0x6d6bf4）；Mi `__ZN17cNetworkComponent*`（C1 @0x5afbc、C2 @0x5adec、D1 @0x5b30c、D0 @0x5b328、Serialize @0x5b500、thunk `__ZThn16_`@0x5ba78） | `cNetworkComponent` | A `.dynsym`；Mi LC_SYMTAB；双样本一致 | L 字符串 `cNetworkComponent::ComponentWallUpdate` @0x5436a8、`cNetworkComponent` @0x54972a、`../source/game/components/NetworkComponent.cpp` @0x543678；W 对应字符串 @0x1404d4548 / 0x1404dc418 / 0x1404d4400；W ctor `0x1400ac900` 在 `[rbx+0x20]` 写次级 vtable `0x1404d3f00`（对应 Replica3 基类子对象），与 A thunk `_ZThn32_` / layout `vtablePtr=0x20` 一致（Mi 32 位为 `+0x10`） | **RENAME** → `cNetworkComponent` |
| `Replica3` 类 `sdk/dst/DstSdk.bro:46` | A `_ZN6RakNet8Replica3C2Ev` @0x959130、D1/D2 @0x9591c8、D0 @0x9592d8、vtable `_ZTVN6RakNet8Replica3E` @0xed4b28 (328 bytes = 2 头 + 39 槽)；Mi `__ZN6RakNet8Replica3C2Ev`@0x24ac80、D1@0x24ae60、D0@0x24ae66、vtable@0x45b860 | `RakNet::Replica3`（继承 `RakNet::NetworkIDObject`；A ctor 先调 `_ZN6RakNet15NetworkIDObjectC2Ev`@plt） | A `.dynsym`；Mi LC_SYMTAB；双样本一致 | W 次级 vtable `0x1404d3f00` 在 `cNetworkComponent` ctor 内被写入 `this+0x20`，非零项恰为 41 个（与 `NetworkRpcImpl::VtableLength()`=41 一致）；A/Mi cNetworkComponent 的 `Serialize` 等虚函数经 `+0x20`/`+0x10` adjustor thunk 覆盖 Replica3 虚函数；L `../foreign/build/raknet/...` 字符串簇 | **RENAME** → `RakNet::Replica3`（注意 `networkID` 实际来自基类 `RakNet::NetworkIDObject`，见字段清单） |
| `RPC4` 类 `sdk/dst/DstSdk.bro:51` | A `_ZN6RakNet4RPC4*`（Signal@0x923958 等 32 个）；Mi `__ZN6RakNet4RPC4*`（Signal@0x2213ca 等 46 个） | `RakNet::RPC4` | A `.dynsym`；Mi LC_SYMTAB；双样本一致 | L 字符串 `../foreign/build/raknet/RPC4Plugin.cpp` @0x5647f8；W 字符串同路径；W `Signal` 锚点 @0x1403bf750（唯一命中） | **RENAME** → `RakNet::RPC4` |
| `ReliabilityLayer` 类 `sdk/dst/DstSdk.bro:55` | A `_ZN6RakNet16ReliabilityLayer*`（InitializeVariables@0x943254、SendBitStream@0x94c00c、D1/D2@0x943610 等 86 个）；Mi `__ZN6RakNet16ReliabilityLayer*`（InitializeVariables@0x23bd6a、SendBitStream@0x2415e0、D1@0x23c520、D2@0x23c0ee 等） | `RakNet::ReliabilityLayer` | A `.dynsym`；Mi LC_SYMTAB；双样本一致 | L 字符串 `../foreign/build/raknet/ReliabilityLayer.cpp` @0x564fa8 / `.h` @0x564fd8；W 字符串同路径；W 锚点 0x1403b065a / 0x1403b0910 / 0x1403ad750 均唯一 | **RENAME** → `RakNet::ReliabilityLayer` |
| `NetworkComponentReplica3` 类 `sdk/dst/DstSdk.bro:62` | —（A/Ai/Mi/Mx 全部 0 命中） | 无此游戏类；最接近真实符号是 `cNetworkComponent` | 无 | W ctor/dtor 两个 bind 实际都解析到同一地址 `0x1400ac949`（函数 `0x1400ac900` 内部），该函数是 `cNetworkComponent::cNetworkComponent`：设置主 vtable `0x1404d4050`、次级 Replica3 vtable `0x1404d3f00`（41 项）；A/Mi 对应 `_ZN17cNetworkComponentC1/C2Ev` | **DEFER_CONFLICT**（不得直接改名；需裁决是改叫 `cNetworkComponent::cNetworkComponent()`/`~cNetworkComponent()` 还是保留为自定义 vtable 锚点，并修复 ctor/dtor bind 同址问题） |
| `HWBuffer` 类 `sdk/dst/DstSdk.bro:67` | A `_ZN8HWBufferC2E10eUsageTypejj`@0x8e9a7c、`D1/D2`@0x8e9a98、`D0`@0x8e9ac8、`Init`@0x8e9acc、vtable `_ZTV8HWBuffer`@0xecc7f8；Mi `__ZN8HWBufferC2...`@0x1c6260、`D2`@0x1c628c、`D1`@0x1c62bc、`D0`@0x1c62ec、`Init`@0x1c6338、vtable@0x457750；Mx C2@0x1001e6288、Init@0x1001e62c0、vtable@0x100401d88 | `HWBuffer` | A `.dynsym`；Mi/Mx LC_SYMTAB；交叉一致 | W 字符串 `..\source\renderlib\OpenGL\HWBuffer.cpp(37) :` @0x140547940/@0x14054795b；W Init 锚点 `0x14038b8d0`（唯一）、dtor `0x14038b7c0`（唯一，专用服无）；W vtable 实测 `[1]=Init`、`[2]=TargetType`（返回 0x8892/0x8893）；L 无 HWBuffer 绑定/字符串（server 无渲染） | **KEEP_MATCHES** |
| `Batcher` 类 `sdk/dst/DstSdk.bro:81` | A `_ZN7BatcherC1/C2`、`_ZN7Batcher5FlushEv`@0x7284d4 等 17 个；Mi `__ZN7Batcher5FlushEv`@0xa81ca 等 16 个；Mx `__ZN7Batcher5FlushEv`@0x100167c6c | `Batcher` | A `.dynsym`；Mi/Mx LC_SYMTAB；交叉一致 | W `Batcher::Flush` 锚点 @ `0x14003a500` 唯一命中（函数入口；内部按 0x2aaaaaaaaaaaaaab 魔数计算顶点步长，匹配批处理 flush 语义）；L 无绑定 | **KEEP_MATCHES** |
| `NetworkTick` 命名空间 `sdk/dst/DstSdk.bro:85` | —（A/Mi/Mx 0 命中） | SDK 逻辑分组/补丁点命名空间，无游戏符号 | 无 | W 三个 bind 均落在函数内部探针地址（见各成员）；无游戏符号 | **KEEP_CUSTOM**（SDK 自定义补丁点命名空间） |
| `cEntity` 类 `sdk/dst/DstSdk.bro:91` | A/Ai 大量 `cEntity*` 参数/方法（326 命中）；Mi 320 命中（如 `cEntity::SetPrefabName` 等）；Mx 310 命中（`__ZN7cEntityC2Ev`@0x100183950、`__ZN7cEntityC1Ev`@0x100183aac 等） | `cEntity` | A `.dynsym`；Mi/Mx LC_SYMTAB；双样本一致 | L 字符串 `void cEntityManager::DestroyEntity(cEntity*)` @0x549600 等 8 处；W 字符串 `cEntity` 6 处（无 PDB/RTTI 名但源码路径/断言串可证）；无 cEntity 函数绑定（仅 layout） | **KEEP_MATCHES** |
| `EntityLuaProxy` 类 `sdk/dst/DstSdk.bro:97` | A `_ZN14EntityLuaProxyC2/C1EP7cEntity`@0x7706d8 等 104 个；Mi `__ZN14EntityLuaProxyC2EP7cEntity`@0xe171c 等 91 个；Mx `__ZN14EntityLuaProxyC2EP7cEntity`@0x100194da0 等 | `EntityLuaProxy` | A `.dynsym`；Mi/Mx LC_SYMTAB；交叉一致 | 无当前目标符号/字符串（L 0 命中、W 0 命中）；仅 platform `.bro` `layout EntityLuaProxy { entity = 0; }` 与 provider 使用；A ctor 实测 `stp x1,x8,[x0]`（entity 在偏移 0） | **KEEP_MATCHES**（旧样本名称完全一致；当前目标侧仅有布局/使用证据、无直接符号锚点，见备注） |
| `BitStream` 值类型 `sdk/dst/DstSdk.bro:102` | A `_ZN6RakNet9BitStreamC1/C2Ev`@0x8f34a4、C1Ej@0x8f34c8 等 595 命中；Mi `__ZN6RakNet9BitStreamC2Ev`@0x1f4dc2 等 566 命中；A ctor 实测：`[0]=d0`(两 u32), `[8]=0`, `[0x10]=this+0x19`(data), `[0x18]=1`(copyData) | `RakNet::BitStream`（完整类型名，非全局 `BitStream`） | A `.dynsym`；Mi LC_SYMTAB；交叉一致 | L 字符串 `../foreign/build/raknet/BitStream.cpp` @0x563360；W 字符串 `..\foreign\build\raknet\BitStream.cpp`；provider `SerializeParametersView` `static_assert(offsetof(..., pro)==304)` 依赖 `sizeof(dst::BitStream)=0x120`（sdk/providers/network_rpc/provider.cpp:187-188） | **RENAME** → `RakNet::BitStream` |

### 2.2 函数 / 方法 / 构造析构 / 虚表槽

| 旧名 | 原始修饰名 | 解码限定名（含签名） | 样本身份及位置 | 当前目标对应依据 | 处理结论 |
|---|---|---|---|---|---|
| `FrameProfiler::Push()` `sdk/dst/DstSdk.bro:19` (`linux:20`, `win:19`) | Mi `__ZN13FrameProfiler4PushEPKcS1_j` @0x280bb6；Mx `__ZN13FrameProfiler4PushEPKcS1_j` @0x100224a9e；A 未导出 | `FrameProfiler::Push(char const*, char const*, unsigned int)` | Mi LC_SYMTAB @0x280bb6；Mx @0x100224a9e | L 签名 `F3 0F 1E FA 0F B6 47 20 84 C0 74 ?? E9` 唯一 @0x44aec0（`FUN_0044aec0`，检查 `[rdi+0x20]` 后尾调 `FUN_0044abe0`）；W 签名 `44 8B 9B 88 02 00 00` 唯一 @0x1403d21b5，`offset(-0x175)` → 0x1403d2040（函数入口，读取 `[rcx+0x18]`、使用 rdx/r8/r9 三参数）；专用服对应 0x14036bc00 | **RENAME** → `FrameProfiler::Push(char const*, char const*, unsigned int)`（SDK 需补 3 个参数；r9 等参数已由 W 入口证实） |
| `FrameProfiler::PushSingleton()` `sdk/dst/DstSdk.bro:20` (`linux:21`) | —（A/Mi/Mx 0 命中） | 无旧样本原名（推断为 singleton 包装，调用同一 Push 体） | 无 | L 签名 `F3 0F 1E FA 48 8B 3D ?? ?? ?? ?? 0F B6 47 20 84 C0 74 ?? E9` 唯一 @0x44aee0（`FUN_0044aee0`：读取全局 `DAT_0067dde0`，检查 `[rax+0x20]`，尾调 `FUN_0044abe0`）；W 无 bind | **DEFER_NO_EVIDENCE**（无语料旧原名；可保留为自定义/合成 anchor 名） |
| `FrameProfiler::Pop()` `sdk/dst/DstSdk.bro:21` (`linux:22`, `win:20`) | Mi `__ZN13FrameProfiler3PopEv` @0x280db2；Mx @0x100224cd4；A 未导出 | `FrameProfiler::Pop()` | Mi LC_SYMTAB @0x280db2；Mx @0x100224cd4 | L 签名 `64 48 8B 1C 25 F8 FF FF FF` 唯一 @0x44aa58，FDE entry `FUN_0044aa40`（反编译：TLS FrameProfiler 栈 `in_FS_OFFSET-8`、减计数、写入 0x48 步长栈项）；W 签名 `81 7F 1C 00 3C 00 00` 唯一 @0x1403d22cd，`offset(-0x7D)` → 0x1403d2250（函数入口，读 `[rcx+0x18]`、TLS 栈）；专用服 0x14036be10 | **KEEP_MATCHES** |
| `cNetworkClientObject2::UpdateNetStats()` `sdk/dst/DstSdk.bro:25` (`linux:25`, `win:22`) | A `_ZN21cNetworkClientObject214UpdateNetStatsEv` @0x83b3fc；Mi `__ZN21cNetworkClientObject214UpdateNetStatsEv` @0x163e1c（双样本一致） | `cNetworkClientObject2::UpdateNetStats()` | A `.dynsym` @0x83b3fc（FUNC 1008 bytes）；Mi @0x163e1c；Ai @0x83b540 | L 签名 `41 56 ...` 唯一 @0x34c824，FDE entry `FUN_0034c820`（反编译：读取 RTT 环/列表，clamp 99999/0x1869e、写 ping）；W 签名唯一 @0x14022ead0（客户端，函数入口，常量 `0x1869f`/`0x1869e`）、专用服 @0x1401f8bb0 | **KEEP_MATCHES** |
| `CoreVm::lua_module()` `sdk/dst/DstSdk.bro:29` (`linux:28`, `win:24`, `imac:19`) | Mi `_index2adr` @0x325aa7；Mx `_index2adr` @0x100233bdd；A 未导出（`index2adr` 0 命中） | `index2adr`（C 局部静态函数；行为 `TValue* index2adr(lua_State*, int)`，比较 -9999/-10000/-10001/-10002） | Mi LC_SYMTAB（n_type 0x24/0x0e）@0x325aa7；Mx @0x100233bdd；Android `.dynsym` 无 | L 签名 `81 FE F1 D8 FF FF 7D ?? 81 FE EF D8 FF FF 74 ?? 81 FE F0 D8 FF FF` 唯一 @0x51fe78 → FDE entry `FUN_0051fe50`，反编译为 Lua 5.1 `index2adr`（负索引栈转换、-10000/-10001/-10002 伪索引）；W 签名唯一 @0x14048a5b7，`offset(-0x37)` → 0x14048a580，反汇编同样为 index2adr（判断 `edx-1`/`0xffffd8f0` 等）；**imac 签名在 Mx 样本 0 命中** | **DEFER_CONFLICT**（旧样本真实名 `index2adr` 已证，linux/win 锚点已证；但 imac 绑定 0 命中、且 SDK 将其用作 Lua 模块偏移基准而非可调用函数，声明签名 `void()` 与真实 `TValue*(lua_State*, int)` 不符——需裁决改名与签名/用途） |
| `CoreVm::register_debug_getsize()` `sdk/dst/DstSdk.bro:30` (`linux:29`, `win:25`, `imac:20`) | Mi `_Z15luaopen_getsizeP9lua_State` @0xe2d6c、`_Z13debug_getsizeP9lua_State` @0xe2c38；Mx `__Z15luaopen_getsizeP9lua_State` @0x100195be8、`__Z13debug_getsizeP9lua_State` @0x100195a98；A 仅导出 `luaopen_debug`@0xc92358（getsize 未导出） | Linux/Windows 锚点 = `luaopen_getsize(lua_State*)`；imac 锚点 = `debug_getsize(lua_State*)`（二者是不同真实符号！） | Mi LC_SYMTAB @0xe2d6c / 0xe2c38；Mx LC_SYMTAB @0x100195be8 / 0x100195a98 | L 签名唯一 @0x2c8985 → FDE entry `FUN_002c8960`：反编译调用 `lua_getfield(L, -10002, "debug")`、`lua_pushcclosure(debug_getsize)`、`lua_setfield("getsize")` = `luaopen_getsize`；W 签名唯一 @0x14013ef17，`offset(-0x27)` → 0x14013eef0（入口，先取字符串 `debug` @0x1404cec6c，注册 getsize）；**imac 签名唯一命中 0x100195a98 = `debug_getsize(lua_State*)`（Mx 符号表证实），并非 `luaopen_getsize`** | **DEFER_CONFLICT**（高亮：win/linux 锚点指向 `luaopen_getsize(lua_State*)`，imac 锚点指向 `debug_getsize(lua_State*)`，同一 SDK 名跨平台指向两个不同真实符号；旧样本两者都有原名，必须拆分/修正 imac 绑定） |
| `CoreVm::execution_error()` `sdk/dst/DstSdk.bro:31` (`linux:30`, `win:26`) | A `lua_setexecutionerror` @0xc6fc48（另 `lua_getexecutionerror`@0xc6fc28、`lua_clearexecutionerror`@0xc6fc38）；Mi `_lua_setexecutionerror` @0x32e348；Mx 符号表无该名（本地裁剪） | `void lua_setexecutionerror(const char*)`（C linkage；A 60 bytes；Mi 反汇编：`cmp [flag],0; strncpy(block,msg,0x1000); mov [flag],block`） | A `.dynsym` @0xc6fc48；Mi LC_SYMTAB @0x32e348；A/Mi 语义一致 | L 签名唯一 @0x523b30（`FUN_00523b30`：全局 flag `DAT_006e6ae0`/0x1000 块 `DAT_006e6b00`、首次置位、空串 `"(no error text)"`、`memcpy_chk`）；W 签名唯一 @0x140490ee0（入口：`cmp [flag(0x140696ab8)],0`、空串 `0x140553630 "(no error text)"`、`strlen`+checked memcpy、store flag）；L/W 文档 `docs/engine-execerror-slots.md` 对应 | **RENAME** → `lua_setexecutionerror`（注意签名为 `void(const char*)`；现 SDK 声明 `void()` 缺参数） |
| `CoreVm::build_type(void*)` `sdk/dst/DstSdk.bro:32` (`linux:31`, `win:27`) | A `_ZN10AppVersion9GetBranchEv` @0x966e3c（返回 `"release"` @0x3e846c）；Mi `__ZN10AppVersion9GetBranchEv` @0x2579b2（返回 `"release"` @0x3b0e4e）；Mx `__ZN10AppVersion9GetBranchEv` @0x10021086b（返回 `"release"` @0x10031f98d） | `AppVersion::GetBranch()`（返回 `char const*`，旧样本三处均得 `"release"`；`AppVersion::GetConfiguration()` 返回 `"PRODUCTION"`，两者不同） | A `.dynsym` @0x966e3c；Mi @0x2579b2；Mx @0x10021086b | L 签名 `48 8D 05 ?? ?? ?? ?? C3` 190 候选；`VerifyReleaseString` 筛出唯一 `0x4296d4`（FDE entry `FUN_004296d0`，反编译 `return "release";`）；W 8 个 `48 8B 05 ?? ?? ?? ?? C3` 候选中 `0x140199d00` 读取全局指针 `0x1405bd7d0` → `0x1404ef888 "release"`（同组 0x140199cd0=`768999`、0x140199ce0=`752`、0x140199d10=`NONE`、0x140199d20=`x64`、0x140199d30=`PRODUCTION`、0x140199d40=`WIN32_STEAM`，与旧样本 AppVersion getter 组顺序/返回值吻合）；⚠ W 当前 `VerifyReleaseString` 比较指针槽字节而非解引用，会拒绝该候选 | **RENAME** → `AppVersion::GetBranch()`（⚠ 见风险项：W 过滤器实现与 `48 8B 05` 指针槽不兼容，需后续修复/确认） |
| `CoreVm::macos_version()` `sdk/dst/DstSdk.bro:33` (`imac:21`) | A `_ZN10AppVersion17GetRevisionStringEv` @0x966e18（经 GOT）；Mi `__ZN10AppVersion17GetRevisionStringEv` @0x257990（返回 `"181048"` @0x3b0e5a）；Mx `__ZN10AppVersion17GetRevisionStringEv` @0x100210855（返回 `"578406"` @0x10034da1b） | `AppVersion::GetRevisionString()`（返回 6 位数字修订串，如 `"181048"`/`"578406"`；provider 按 6 字符 parse 为版本整数） | A `.dynsym` @0x966e18；Mi @0x257990；Mx @0x100210855 | imac 签名 `48 8D 05 ?? ?? ?? ?? C3` 在 Mx 样本 105 候选；其中正确候选 `0x100210855` 即 Mx 符号表 `AppVersion::GetRevisionString()`，指向 `"578406"`；⚠ 当前 `VerifyMacosVersion` 为恒 true stub（NativeModuleHost.cpp:1364），105 个 distinct targets 会触发 `Ambiguous`（Resolution.cpp:144） | **RENAME** → `AppVersion::GetRevisionString()`（⚠ 需修 mac 过滤器/明确候选规则，否则实际解析失败） |
| `FpsRender::notebook_mode()` `sdk/dst/DstSdk.bro:37` (`win:29`) | —（A/Mi/Mx `notebook` 0 命中） | 无旧样本原名（合成名；语义为 FPS 限制 setter） | 无 | W 签名 `F3 0F 11 89 D8 01 00 00` 唯一 @0x14000999e，`offset(-0x3E)` → 0x140009960（函数入口：写 `[rcx+0x1d4]` 开关、按 dl 选择双浮点常量写 `[rcx+0x1d0]`/`[rcx+0x1d8]`、虚调 `[rcx+0x68]->[vtable+0x58]`；专用服对应 0x1400097b0）；`where(VerifyNotebookMode)` 当前返回 true（但仅 1 唯一命中） | **DEFER_NO_EVIDENCE**（无旧样本原名；目标锚点已验证，可保留自定义名） |
| `FpsRender::notebook_config()` `sdk/dst/DstSdk.bro:38` (`win:30`) | —（A/Mi/Mx `notebook` 0 命中） | 无旧样本原名 | 无 | W 签名 `80 B9 D4 01 00 00 00` 唯一 @0x14000a666，`offset(-0x6)` → 0x14000a660（函数入口：读 `[rcx+0x1d4]`、选两套字符串、调用 0x140007f60/0x1403d79c0/0x140007ff0；专用服 0x14000a460） | **DEFER_NO_EVIDENCE** |
| `NetworkComponent::Serialize()` `sdk/dst/DstSdk.bro:43` (`win:32`) | A `_ZN17cNetworkComponent9SerializeEPN6RakNet19SerializeParametersE` @0x6d6778（+ `_ZThn32_` thunk @0x6d6bf4）；Mi `__ZN17cNetworkComponent9SerializeEPN6RakNet19SerializeParametersE` @0x5b500（+ `__ZThn16_` @0x5ba78） | `cNetworkComponent::Serialize(RakNet::SerializeParameters*)` | A `.dynsym` @0x6d6778（FUNC 1148 bytes）；Mi @0x5b500 | W 签名 `C7 87 34 01 00 00 03 00 00 00` 唯一 @0x1400ad07b（在 `cNetworkComponent::Serialize` 内：写 `[rdi+0x134]=3`（RDI=SerializeParameters*），前有 `[rdi+0x13c]=r12d`、读 `[rsi+0x1c8]`/`[rsi+0x1d8]` 等；与 provider 注释 SerializeParameters+0x134 对应）；L 无绑 | **RENAME** → `cNetworkComponent::Serialize(RakNet::SerializeParameters*)`（注意 SDK 声明静态无参需补参数/成员语义） |
| `RPC4::Signal()` `sdk/dst/DstSdk.bro:52` (`win:33`) | A `_ZN6RakNet4RPC46SignalEPKcPNS_9BitStreamE14PacketPriority17PacketReliabilitycNS_13AddressOrGUIDEbbP15cNetworkManager` @0x923958；Mi `__ZN6RakNet4RPC46SignalEPKcPNS_9BitStreamE14PacketPriority17PacketReliabilitycNS_13AddressOrGUIDEbb` @0x2213ca | Android: `RakNet::RPC4::Signal(char const*, RakNet::BitStream*, PacketPriority, PacketReliability, char, RakNet::AddressOrGUID, bool, bool, cNetworkManager*)`；macOS: 同前 8 参数（**无 `cNetworkManager*`**） | A `.dynsym` @0x923958（FUNC 876 bytes）；Mi @0x2213ca；双样本实参列表不一致 | W 签名 `48 81 EC 30 03 00 00 ...` 唯一 @0x1403bf757，`offset(-0x7)` → 0x1403bf750（函数入口，`sub rsp,0x330`，读 5 个寄存器参数+栈参数；L 字符串 `RPC4Plugin.cpp`；W 同路径） | **DEFER_CONFLICT**（旧样本真实限定名均为 `RakNet::RPC4::Signal`；但 Android 9 参 vs macOS 8 参与 SDK 无参声明三方不一致，需仲裁最终签名/是否按平台分签名） |
| `ReliabilityLayer::InitializeVariables()` `sdk/dst/DstSdk.bro:56` (`win:34`) | A `_ZN6RakNet16ReliabilityLayer19InitializeVariablesEv` @0x943254；Mi `__ZN6RakNet16ReliabilityLayer19InitializeVariablesEv` @0x23bd6a | `RakNet::ReliabilityLayer::InitializeVariables()` | A `.dynsym` @0x943254（FUNC 644 bytes）；Mi @0x23bd6a；双样本一致 | W 签名 `48 8D 8B F0 12 00 00 33 D2 41 B8 80` 唯一 @0x1403b065a（位于函数 `0x1403b0620`–… 内部：连续 `lea rcx,[rbx+0x11f0/0x1270/0x12f0/...]; memset(...,0,0x80)` 初始化变量，符合 InitializeVariables）；L 无绑 | **RENAME** → `RakNet::ReliabilityLayer::InitializeVariables()`（⚠ W 锚点为函数内地址而非入口，当前 `GameNetwork.cpp` 仅作非空检查） |
| `ReliabilityLayer::SendBitStream(void*,void*,void*,void*,void*,unsigned long long)` `sdk/dst/DstSdk.bro:57-58` (`win:38`) | A `_ZN6RakNet16ReliabilityLayer13SendBitStreamEPNS_13RakPeerSocketERNS_13SystemAddressEPNS_9BitStreamEm` @0x94c00c；Mi `__ZN6RakNet16ReliabilityLayer13SendBitStreamEPNS_13RakNetSocket2ERNS_13SystemAddressEPNS_9BitStreamEPNS_12RakNetRandomEy` @0x2415e0 | Android: `SendBitStream(RakNet::RakPeerSocket*, RakNet::SystemAddress&, RakNet::BitStream*, unsigned long)`（4 参）；macOS: `SendBitStream(RakNet::RakNetSocket2*, RakNet::SystemAddress&, RakNet::BitStream*, RakNet::RakNetRandom*, unsigned long long)`（5 参）；SDK: explicit self + 5 参（等于 macOS 形态） | A `.dynsym` @0x94c00c；Mi @0x2415e0；双样本参数个数/类型不一致 | W 签名 `40 53 ... 41 8B 39 48` 唯一 @0x1403b0910（函数入口，读 `[r9]` 等 5 参形态；与 macOS 5 参一致）；L 无绑 | **DEFER_CONFLICT**（限定名 `RakNet::ReliabilityLayer::SendBitStream` 明确；但 Android 2.3.1 与 macOS i386 实参列表不同，SDK 声明跨平台不能单一匹配） |
| `ReliabilityLayer::~ReliabilityLayer()` `sdk/dst/DstSdk.bro:59` (`win:39`) | A `_ZN6RakNet16ReliabilityLayerD1Ev` / `D2Ev` @0x943610；Mi `__ZN6RakNet16ReliabilityLayerD1Ev`@0x23c520、`D2Ev`@0x23c0ee | `RakNet::ReliabilityLayer::~ReliabilityLayer()` | A `.dynsym` @0x943610；Mi LC_SYMTAB @0x23c520/0x23c0ee；双样本一致 | W 签名 `48 89 5C 24 10 ...` 唯一 @0x1403ad750（函数入口，初始化两处 vtable 指针 `0x140549080`/`0x140549058` 后调用析构体 0x1403aa890/0x1403a0e10 等；L 字符串 `ReliabilityLayer.cpp`；W 同路径） | **RENAME** → `RakNet::ReliabilityLayer::~ReliabilityLayer()` |
| `NetworkComponentReplica3::NetworkComponentReplica3() [ctor]` `sdk/dst/DstSdk.bro:63` (`win:35`) | —（无此符号）；同名真实源符号 A `_ZN17cNetworkComponentC1Ev`/`C2Ev` @0x6d5fe4；Mi `__ZN17cNetworkComponentC1Ev`@0x5afbc / `C2Ev`@0x5adec | 无 `NetworkComponentReplica3` 类；候选真实名 `cNetworkComponent::cNetworkComponent()` | A/Mi 只有 `cNetworkComponent`；Mx 无 cNetworkComponent 符号；无 `NetworkComponentReplica3` | W 签名唯一 @0x1400ac950，`offset(-7)` → 0x1400ac949（函数 `0x1400ac900` 内 `lea rax,[rip+0x4275b0]` → vtable `0x1404d3f00`，随后 `mov [rbx+0x20],rax`；主 vtable 0x1404d4050 已在 0x1400ac93f 写入 [rbx]；该函数为 `cNetworkComponent` ctor；`0x1404d3f00` 41 项与 Provider `VtableLength()==41` 吻合） | **DEFER_CONFLICT**（高亮：目标锚点是 `cNetworkComponent` ctor 内部取次级 vtable 的探针；无 `NetworkComponentReplica3` 类原名。与下方 dtor 绑定同址，必须裁决） |
| `NetworkComponentReplica3::~NetworkComponentReplica3() [dtor]` `sdk/dst/DstSdk.bro:64` (`win:36`) | —（无此符号）；同名真实源符号 A `_ZN17cNetworkComponentD1Ev`@0x6d60f8、`D0Ev`@0x6d64ac；Mi `__ZN17cNetworkComponentD1Ev`@0x5b30c、`D0Ev`@0x5b328 | 无 `NetworkComponentReplica3` 类；候选真实名 `cNetworkComponent::~cNetworkComponent()` | A/Mi 只有 `cNetworkComponent` 析构变体 | W 与 ctor 使用完全相同的 sig+offset，解析到同一地址 0x1400ac949（并非析构函数入口；目标专用服同为 0x1400ac949） | **DEFER_CONFLICT**（高亮：与 ctor 绑定重复/同址，未指向析构函数；需修复或改语义） |
| `HWBuffer::Init(void*, void const*)` `sdk/dst/DstSdk.bro:73` (`win:41`) | A `_ZN8HWBuffer4InitEPKv` @0x8e9acc；Mi `__ZN8HWBuffer4InitEPKv` @0x1c6338；Mx `__ZN8HWBuffer4InitEPKv` @0x1001e62c0 | `HWBuffer::Init(void const*)`（成员函数且为虚函数；Itanium vtable[2]、MSVC vtable[1]） | A `.dynsym` @0x8e9acc（FUNC 284 bytes）；Mi LC_SYMTAB @0x1c6338；Mx LC_SYMTAB @0x1001e62c0 | W 签名 `48 89 5C 24 08 ...` 唯一 @0x14038b8d0（函数入口，RCX=this, RDX=data；`glGenBuffers(1,this+0x10)`、`glBindBuffer`、`GetGLUsage` 等；专用服 0 命中）；W vtable slot[1]=0x14038b8d0（如 0x1404cb9c8/0x1405461c8）；Mi vtable slot[2]=0x1c6338 | **KEEP_MATCHES**（名称匹配；SDK static + 显式 `void* self` 表示成员 this） |
| `HWBuffer::~HWBuffer()` `sdk/dst/DstSdk.bro:74` (`win:42`) | A `_ZN8HWBufferD1Ev`/`D2Ev` @0x8e9a98、`D0Ev` @0x8e9ac8；Mi `__ZN8HWBufferD2Ev`@0x1c628c、`D1Ev`@0x1c62bc、`D0Ev`@0x1c62ec | `HWBuffer::~HWBuffer()` | A `.dynsym` @0x8e9a98/0x8e9ac8；Mi @0x1c628c/0x1c62bc/0x1c62ec；Mx 亦存在 | W 签名 `40 53 48 83 EC 20 48 8D 05 ...` 唯一 @0x14038b7c0（函数入口，设 vtable `0x1404cb9c0`、`lea rdx,[rbx+0x10]`、调 glDeleteBuffers；专用服 0 命中） | **KEEP_MATCHES** |
| `vtable HWBuffer::TargetType()` `sdk/dst/DstSdk.bro:77-79` | A `_ZN11IndexBuffer10TargetTypeEv`@0x8f33ac（返回 0x8893? 见下）、`_ZN12VertexBuffer10TargetTypeEv`@0x8f33d8；Mi `__ZN11IndexBuffer10TargetTypeEv`@0x1cf27e、`__ZN12VertexBuffer10TargetTypeEv`@0x1cf2b6；Mx `__ZN11IndexBuffer10TargetTypeEv` etc.；HWBuffer 基类本身无 TargetType 实现符号（纯虚，vtable slot 为空） | `IndexBuffer::TargetType()` / `VertexBuffer::TargetType()`；`HWBuffer` 基类对应纯虚槽 | A `.dynsym` @0x8f33ac/0x8f33d8；Mi @0x1cf27e/0x1cf2b6；A vtable `_ZTV8HWBuffer`@0xecc7f8、Mi vtable@0x457750（Itanium：slot0 D1、slot1 D0、slot2 Init、slot3 纯虚 0） | W `TargetType` 返回常量函数：0x14038b960 返回 `0x8892`（GL_ARRAY_BUFFER，VertexBuffer vtable `0x1404cb9c0` slot[2]）、0x14038d320 返回 `0x8893`（GL_ELEMENT_ARRAY_BUFFER，IndexBuffer vtable `0x1405461c0` slot[2]）；`HWBuffer::Init` @0x14038b8d0 占 slot[1]（MSVC）。**MSVC slot[2]=TargetType；Itanium（macOS）slot[3]=TargetType、slot[2]=Init**（Mi vtable 实测 + `docs/render-hook-design.md:565-568`） | **KEEP_MATCHES**（名称匹配真实虚方法名；⚠ `[2]` 仅对 MSVC ABI 成立，macOS Itanium 槽号为 `[3]`；当前 imac.bro 未绑定 vtable，需按平台说明） |
| `Batcher::Flush(void*)` `sdk/dst/DstSdk.bro:82` (`win:43`) | A `_ZN7Batcher5FlushEv` @0x7284d4；Mi `__ZN7Batcher5FlushEv` @0xa81ca；Mx `__ZN7Batcher5FlushEv` @0x100167c6c | `Batcher::Flush()`（成员函数；SDK 以 static + 显式 `void* self` 表示） | A `.dynsym` @0x7284d4（FUNC 688 bytes）；Mi @0xa81ca；Mx @0x100167c6c | W 签名 `4C 8B DC 49 89 6B 18 ... 48 BD AB AA AA AA AA AA AA 2A` 唯一 @0x14003a500（函数入口，读取 `[rcx+0x78]`/`[rcx+0x70]` 计算 BatchVertex 数、魔数 0x2aaa...；L 无绑） | **KEEP_MATCHES** |
| `NetworkTick::reset_value()` `sdk/dst/DstSdk.bro:86` (`win:45`) | —（A/Mi/Mx 无 NetworkTick 符号） | 无旧样本原名（合成补丁点名） | 无 | W 签名 `BB 0F 00 00 00 48 83 B9 88 02 00 00 00` 唯一 @0x1401bd157，`offset(1)` → 0x1401bd158（`mov ebx,0xf` 的立即数字节，位于函数 0x1401bd110–0x1401bd172 内；provider 把它当 `char*` 写 download tick；不是函数入口） | **DEFER_NO_EVIDENCE**（补丁点标签，非编译符号；需保留自定义或另证） |
| `NetworkTick::client_tick_time()` `sdk/dst/DstSdk.bro:87` (`win:46`) | —（同上） | 无旧样本原名 | 无 | W 签名 `44 8D 76 64` 唯一 @0x1401bd1a3，`offset(3)` → 0x1401bd1a6（`lea r14d,[rsi+0x64]` 的立即数 0x64=100，位于函数 0x1401bd172 内；写 uploadtime=1000/upload_tick） | **DEFER_NO_EVIDENCE** |
| `NetworkTick::update_fps()` `sdk/dst/DstSdk.bro:88` (`win:47`) | —（同上） | 无旧样本原名 | 无 | W 签名 `41 BC 0A 00 00 00 85 D2` 唯一 @0x1401bd122（`mov r12d,0xa; test edx,edx`，函数 0x1401bd110 内；`+2` 为 upload tick 立即数、`+6` 三字节 `85 D2 74` 为被 NOP/JMP 补丁窗口） | **DEFER_NO_EVIDENCE** |

> 注：`FrameProfiler::Push`/`PushSingleton`/`Pop` 在 `DstSdk.linux.bro` 使用 `.map(LinuxFdeEntry)`（GCC 9 把 Push 拆 wrapper + `.part.0`）；上表给出的是匹配地址/FDE 入口，二者均在目标内存实际验证。

### 2.3 扩展 SDK 中出现的游戏侧符号引用索引（均指向 §2.1/2.2 同名条目）

| 引用位置 | 引用符号 | 对应条目结论 |
|---|---|---|
| `sdk/providers/core_vm/provider.cpp:101,104,110,117,122,136` | `dst::CoreVm::lua_module` / `register_debug_getsize` / `build_type` / `execution_error` / `macos_version` | 分别见上表（DEFER_CONFLICT / DEFER_CONFLICT / RENAME / RENAME / RENAME） |
| `sdk/providers/fps_render/provider.cpp:63,70` | `dst::FpsRender::notebook_config` / `notebook_mode` | DEFER_NO_EVIDENCE（两处） |
| `sdk/providers/network_rpc/provider.cpp:29,36,43,51,196` | `dst::RPC4::Signal`、`dst::NetworkComponent::Serialize`、`dst::ReliabilityLayer::InitializeVariables`、`dst::symbols::NetworkComponentReplica3Ctor` | DEFER_CONFLICT / RENAME / RENAME / DEFER_CONFLICT |
| `sdk/providers/network_rpc/provider.cpp:70,80,89` | `dst::NetworkComponent::vtablePtr`（layout `0x20`） | 字段 DEFER_NO_EVIDENCE（偏移有证据） |
| `sdk/providers/network_rpc/provider.cpp:99,108,156` | `dst::Replica3::vtablePtr`、`networkID` | 字段 DEFER_NO_EVIDENCE（layout 见字段清单） |
| `sdk/providers/network_rpc/provider.cpp:177` | `dst::BitStream` | RENAME → `RakNet::BitStream` |
| `sdk/providers/network_rpc/provider.cpp:127`（注释） | `SerializeParameters` / `Replica3` | Replica3 → `RakNet::Replica3`；SerializeParameters 是参数类型名（`RakNet::SerializeParameters`） |
| `sdk/providers/network_stats/provider.cpp:80,113`；`ClientPingDecode.cpp:1`；`ClientPingDecode.hpp:8`（注释） | `dst::cNetworkClientObject2::UpdateNetStats` | KEEP_MATCHES |
| `sdk/providers/network_tick/provider.cpp:44-46` | `dst::NetworkTick::{reset_value,client_tick_time,update_fps}` | DEFER_NO_EVIDENCE（三项） |
| `sdk/providers/sim_lagcomp/provider.cpp:19,24,26-28,31,33-35,38,40-41` | `dst::EntityLuaProxy`（entity）、`dst::cEntity`（worldPosX/Y/Z） | 类 KEEP_MATCHES；字段 DEFER_NO_EVIDENCE |
| `sdk/providers/network_stats/provider.cpp` / `ClientPingDecode.hpp` | `cPlayerListingData`（注释）、`RakNetGUID`（注释，ClientPingDecode.cpp:513） | 游戏侧类型提及；未在 .bro 声明（自定义解码器注释，不影响符号重命名）；供后续知识库/type 引用核对 |

---

## 3. 字段项清单（真实符号/DWARF 证据 vs 无证据项）

说明：两份主样本与 macOS x64 样本均**无 DWARF 调试段**（Android 仅 `.dynsym`，macOS 仅 `LC_SYMTAB`/N_STAB，不含字段名）；C++ 类字段名不进入 ELF `.dynsym` 或 Mach-O 符号名。因此**所有字段名均无符号/DWARF 原名证据**；下列偏移证据仅能证明布局几何，不能证明字段名：

| 字段（旧名，path:line） | 偏移/布局（当前 SDK） | 有真实符号/DWARF 证据？ | 反汇编/布局证据（仅偏移，不证明命名） | 处理结论 |
|---|---|---|---|---|
| `NetworkComponent::vtablePtr` `DstSdk.bro:42` | `linux/win/imac:16` = `0x20` | 否（无字段符号/DWARF） | A `_ZThn32_` adjustor thunk 指向 Replica3 子对象位于 `+0x20`；Mi `_ZThn16_` 为 `+0x10`；W ctor `0x1400ac900` 在 `[rbx+0x20]` 写次级 vtable `0x1404d3f00` | **DEFER_NO_EVIDENCE**（字段名无证；偏移 0x20 有 W/A 证据） |
| `Replica3::vtablePtr` `DstSdk.bro:47` | `0x0`（`layout Replica3: vtablePtr=0`） | 否 | A `RakNet::Replica3` ctor 0x959130：先调 `NetworkIDObjectC2`，在 `[x19]` 写 vtable（`ldr/str [x0],#0x28`）；Mi vtable@0x45b860、Mx/A 符号表证明 vtable 位置/名称 | **DEFER_NO_EVIDENCE**（字段名无证；offset 0 有证据） |
| `Replica3::networkID` `DstSdk.bro:48` | `0x8` | 否 | A Replica3 继承 `RakNet::NetworkIDObject`（ctor 调用 `_ZN6RakNet15NetworkIDObjectC2Ev`）；Mi/A 存在 `RakNet::NetworkIDObject::GetNetworkID() const`（Mi @0x21e1a6）— `networkID` 很可能是 `NetworkIDObject` 基类字段而非 `Replica3` 自有字段（[INFERENCE] 字段归属待确认） | **DEFER_NO_EVIDENCE**（并高亮归属疑点：可能属于 `RakNet::NetworkIDObject`） |
| `HWBuffer::vtablePtr` `DstSdk.bro:68` | `0x0` | 否 | A ctor 0x8e9a7c：`str x8,[x0]` 写入 vtable；A Init/dtor 读取/重写 `[x0]`；W vtable 引用 | **DEFER_NO_EVIDENCE**（字段名无证；offset 0 有证） |
| `HWBuffer::stride` `DstSdk.bro:69` | `0x8` | 否 | A ctor `stp w2,w3,[x0,#0x8]`（w2/w3 来自 `uint,uint` 两参；W layout 同偏移；Mi 32 位为 0x4/0x8 见 docs） | **DEFER_NO_EVIDENCE**（偏移有证） |
| `HWBuffer::count` `DstSdk.bro:70` | `0xc` | 否 | 同上 `stp w2,w3,[x0,#0x8]` 的第二字；A Init 后续使用 `[x21+0x8]`/`[x21+0xc]`（`ldp w22,w21,[x21,#0x8]`） | **DEFER_NO_EVIDENCE**（偏移有证） |
| `HWBuffer::glBufferID` `DstSdk.bro:71` | `0x10` | 否 | A Init 0x8e9acc：`add x1,x21,#0x10; mov w0,#1; bl glGenBuffers`；`ldr w1,[x21,#0x10]; bl glBindBuffer` | **DEFER_NO_EVIDENCE**（偏移有证） |
| `HWBuffer::usageType` `DstSdk.bro:72` | `0x14`（类型 `eUsageType`） | 否 | A ctor `str w1,[x0,#0x14]`；A Init 读 `[x21,#0x14]` 并比较 9/10/12…（同 GetGLUsage）；W layout 同偏移；W vtable/Init 锚点存在 | **DEFER_NO_EVIDENCE**（偏移有证；值语义见 eUsageType 冲突） |
| `cEntity::worldPosX` `DstSdk.bro:92` | `0x1f0` | 否 | 当前仅 layout 声明；本次未在目标反汇编中核到该字段偏移（不强行认定） | **DEFER_NO_EVIDENCE** |
| `cEntity::worldPosY` `DstSdk.bro:93` | `0x1f4` | 否 | 同上 | **DEFER_NO_EVIDENCE** |
| `cEntity::worldPosZ` `DstSdk.bro:94` | `0x1f8` | 否 | 同上 | **DEFER_NO_EVIDENCE** |
| `EntityLuaProxy::entity` `DstSdk.bro:98` | `0x0` | 否 | A `EntityLuaProxy::EntityLuaProxy(cEntity*)` 0x7706d8：`stp x1,x8,[x0]` → 第一字存 cEntity*；W/L 无直接符号/字符串；仅 layout 依赖 | **DEFER_NO_EVIDENCE**（偏移 0 有 A 证据；字段名/目标侧无证） |
| `BitStream::numberOfBitsUsed` `DstSdk.bro:103` | `0x0` | 否 | A `BitStream::BitStream()` 0x8f34a4：`ldr d0,[0x3c8d68]; str d0,[x0]`（写入偏移 0 的两个 u32 初始值，其一应为 used/allocated）；字段名未在符号表出现 | **DEFER_NO_EVIDENCE**（layout 有证；名称按 RakNet 源码推断） |
| `BitStream::numberOfBitsAllocated` `DstSdk.bro:104` | `0x4` | 否 | 同上 | **DEFER_NO_EVIDENCE** |
| `BitStream::readOffset` `DstSdk.bro:105` | `0x8` | 否 | A ctor `str wzr,[x0,#0x8]`；Mi/Mx 无字段名 | **DEFER_NO_EVIDENCE** |
| `BitStream::reserved0` `DstSdk.bro:106` | `0xc` | 否 | A ctor 未显式写 0xc（可能 padding/保留）；纯 SDK 合成字段名（无原名） | **DEFER_NO_EVIDENCE**（疑为合成 padding 字段，需裁决） |
| `BitStream::data` `DstSdk.bro:107` | `0x10` | 否 | A ctor `add x9,x0,#0x19; str x9,[x0,#0x10]`（data 指向内联 stackData+1? 指向 `0x19`）；布局与 provider static_assert 吻合 | **DEFER_NO_EVIDENCE** |
| `BitStream::copyData` `DstSdk.bro:108` | `0x18` | 否 | A ctor `mov w8,#1; strb w8,[x0,#0x18]` | **DEFER_NO_EVIDENCE** |
| `BitStream::stackData[256]` `DstSdk.bro:109` | `0x19` | 否 | A ctor 内联缓冲起始 `x0+0x19` 被 data 指针引用；大小 256 与 provider `offsetof(pro)==304` 自洽 | **DEFER_NO_EVIDENCE** |
| `BitStream::tailPad[7]` `DstSdk.bro:110` | `0x119` | 否 | 纯 SDK 合成对齐字段（使 sizeof=0x120）；无原名 | **DEFER_NO_EVIDENCE**（合成字段） |

---

## 4. G2a 实际执行改名清单（`RENAME`，8 组纯改名）

父会话裁决 `msg_ff281120904d`：本轮实际执行下列 8 组纯改名，**严格不改任何函数签名、语义、数值、锚点、ABI 或行为**。G1 原先提出的 `FrameProfiler::Push(char const*, char const*, unsigned int)` 参数补齐与 `cNetworkComponent::Serialize(RakNet::SerializeParameters*)` 参数补齐均**未执行**；`FrameProfiler::Push()` 保持无参，`cNetworkComponent::Serialize()` 保持 `static void Serialize();`，`RakNet::ReliabilityLayer::SendBitStream(...)` 保持 6 参签名，`AppVersion::GetBranch(void* self)` 严格保留 `(void* self)` 签名不变。

**核实分层**：下表将「类型/命名空间已核实」与「成员函数原型已核实」分开标注；类型/命名空间改名不代表其成员函数原型也已核实。

| # | 旧名（path:line） | 新名（真实原名 + 签名；含限定命名空间/类） | 类型/命名空间已核实 | 成员函数原型已核实 | 备注 |
|---|---|---|---|---|---|
| 1 | `NetworkComponent` `sdk/dst/DstSdk.bro:45` | `cNetworkComponent` | 是（旧样本 A/Mi + L/W 字符串双证） | 否（保持 `static void Serialize();` 原签名不变） | 仅类名改名，成员函数签名与锚点不动 |
| 2 | `Replica3` `sdk/dst/DstSdk.bro:51` | `RakNet::Replica3` | 是（旧样本 A@0x959130 / Mi@0x24ac80） | 不适用（无成员函数声明） | 仅类型/命名空间改名；`networkID` 字段归属见 §5.2 |
| 3 | `RPC4` `sdk/dst/DstSdk.bro:56` | `RakNet::RPC4` | 是（旧样本 A/Mi；L/W RPC4Plugin.cpp 路径） | 否（保持 `static void Signal();` 原签名不变） | `Signal` 实参列表冲突标 `DEFER_CONFLICT`（见 §5.1） |
| 4 | `ReliabilityLayer` `sdk/dst/DstSdk.bro:60` | `RakNet::ReliabilityLayer` | 是（旧样本 A/Mi；L/W ReliabilityLayer.cpp 路径） | 否（保持 `InitializeVariables()`、`SendBitStream(...)` 6 参、`~ReliabilityLayer()` 原签名不变） | `SendBitStream` 实参列表冲突标 `DEFER_CONFLICT`（见 §5.1） |
| 5 | `BitStream` `sdk/dst/DstSdk.bro:68` | `RakNet::BitStream` | 是（旧样本 A/Mi 大量符号；A ctor 0x8f34a4 验证布局） | 不适用（保持 `0x120` 布局与全部字段不变） | 仅类型/命名空间改名 |
| 6 | `CoreVm::execution_error()` `sdk/dst/DstSdk.bro:33` | `lua_setexecutionerror`（顶层，签名保持 `void lua_setexecutionerror();`） | 是（旧样本 A `lua_setexecutionerror`@0xc6fc48、Mi `_lua_setexecutionerror`@0x32e348） | 否（未改签名；G1 建议的 `const char*` 参数不落地） | L `0x523b30` / W `0x140490ee0` 语义一致 |
| 7 | `CoreVm::build_type(void*)` `sdk/dst/DstSdk.bro:36` | `AppVersion::GetBranch(void* self)`（`namespace AppVersion`，返回 `char const*`） | 是（旧样本三处 `AppVersion::GetBranch` 均返回 `"release"`） | 否（严格保留 `(void* self)` 签名不变） | L `0x4296d0` 返回 `"release"`；⚠ W `VerifyReleaseString` 过滤器风险另列于 §5.2 |
| 8 | `CoreVm::macos_version()` `sdk/dst/DstSdk.bro:37` | `AppVersion::GetRevisionString()`（`namespace AppVersion`，返回 `char const*`） | 是（Mi 返回 `"181048"`、Mx 0x100210855 返回 `"578406"`） | 否（保持 `const char* GetRevisionString();` 签名不变） | imac 签名匹配该候选；⚠ `VerifyMacosVersion` 105 候选歧义另列于 §5.2 |

**本轮未执行（`DEFER_CONFLICT`，6 类）**：`eUsageType` 枚举值/名称冲突、`CoreVm::lua_module` 角色/签名/平台冲突、`CoreVm::register_debug_getsize` 跨平台指向两个真实符号、`RPC4::Signal` 跨样本实参列表冲突、`ReliabilityLayer::SendBitStream` 跨样本实参列表冲突、`NetworkComponentReplica3` 类不存在且 ctor/dtor 同址。详见 §5.1。

**过滤器风险（2 项，另列）**：
1. Windows `AppVersion::GetBranch`（原 `CoreVm::build_type`）的 `VerifyReleaseString` 不兼容 `48 8B 05` 指针槽，当前实现会拒绝 W 候选 `0x140199d00`。
2. macOS `AppVersion::GetRevisionString`（原 `CoreVm::macos_version`）的 `VerifyMacosVersion` 仍是恒真 stub，Mx 样本 105 候选歧义。详见 §5.2。

---

## 5. 重载项与冲突项清单（`DEFER_OVERLOAD` / `DEFER_CONFLICT`，兼容性冲突高亮）

### 5.1 高亮兼容性/语义冲突（需协调者裁决，`DEFER_CONFLICT`）

1. **`eUsageType` 枚举值/名称冲突（高亮，4 项错位）** — `sdk/dst/DstSdk.bro:6-16`
   - 实测 `GetGLUsage(eUsageType)`：Mi @0x1c6158 完整覆盖 9 个值：`9→GL_STATIC_DRAW(0x88E4)`、`10→GL_STREAM_DRAW(0x88E0)`、`12→GL_DYNAMIC_DRAW(0x88E8)`、`17→GL_STATIC_READ(0x88E5)`、`18→GL_STREAM_READ(0x88E1)`、`20→GL_DYNAMIC_READ(0x88E9)`、`33→GL_STATIC_COPY(0x88E6)`、`34→GL_STREAM_COPY(0x88E2)`、`36→GL_DYNAMIC_COPY(0x88EA)`；A @0x8e99f4 仅保留 9/10/12 三分支，映射一致（`12→0x88E8` 同样否定 SDK `STATIC_COPY=12`）。
   - SDK 当前声明：`STATIC_COPY=12`、`STREAM_COPY=20`、`DYNAMIC_READ=33`、`DYNAMIC_DRAW=34`，与上述确认映射冲突（值 12/20/33/34 的名字需重排为 `DYNAMIC_DRAW=12`、`DYNAMIC_READ=20`、`STATIC_COPY=33`、`STREAM_COPY=34`）。类型名 `eUsageType` 本身与旧样本一致，但枚举值语义不能按现状保留。
2. **`CoreVm::register_debug_getsize()` 跨平台指向两个真实符号（高亮）** — `DstSdk.bro:30`；`linux:29`、`win:25`、`imac:20`
   - 旧样本两者都存在：`luaopen_getsize(lua_State*)`（Mi 0xe2d6c / Mx 0x100195be8）与 `debug_getsize(lua_State*)`（Mi 0xe2c38 / Mx 0x100195a98）。
   - 视觉证据：Linux 锚点 `FUN_002c8960` = `luaopen_getsize`（`lua_getfield(L,-10002,"debug")` + `lua_pushcclosure` + `lua_setfield("getsize")`）；W 锚点 `0x14013eef0` 同型（先取 `"debug"` 再注册 getsize）；**imac 签名唯一命中 Mx `0x100195a98` = `debug_getsize(lua_State*)`**（不是注册函数）。
   - 裁决：拆分平台名/修 imac bind；不能把同一 SDK 名直接改成单一真实名。
3. **`RPC4::Signal()` 跨样本实参列表冲突（高亮）** — `DstSdk.bro:52`；`win:33`
   - A（Android 2.3.1）@0x923958：9 参（末参 `cNetworkManager*`）；Mi（macOS i386）@0x2213ca：8 参（无 `cNetworkManager*`）；SDK 声明 `Signal()` 无参。目标 W 锚点 0x1403bf750 已验证（5 寄存器+栈参），但最终 API 签名/是否按平台分签名需裁决。
4. **`ReliabilityLayer::SendBitStream(...)` 跨样本实参列表冲突（高亮）** — `DstSdk.bro:57-58`；`win:38`
   - A：`SendBitStream(RakNet::RakPeerSocket*, RakNet::SystemAddress&, RakNet::BitStream*, unsigned long)`（4 参数，无 `RakNetRandom*`）；Mi：`SendBitStream(RakNet::RakNetSocket2*, RakNet::SystemAddress&, RakNet::BitStream*, RakNet::RakNetRandom*, unsigned long long)`（5 参数）。SDK 当前 6 参（self+5）匹配 Mi，不匹配 A；W 目标锚点 0x1403b0910 唯一但尚未逐参数验证（旧样本冲突本身已需裁决）。
5. **`NetworkComponentReplica3` 类不存在 / ctor 与 dtor 同址（高亮）** — `DstSdk.bro:62-65`；`win:35-36`
   - A/Ai/Mi/Mx 均无 `NetworkComponentReplica3` 符号；真实相关类为 `cNetworkComponent`（A C1/C2 @0x6d5fe4；Mi C1 @0x5afbc / C2 @0x5adec；析构 A D1 @0x6d60f8 / D0 @0x6d64ac；Mi D1 @0x5b30c / D0 @0x5b328）。
   - W 两个 bind 使用相同 sig+offset，均解析到 `0x1400ac949`（函数 `0x1400ac900` 内部）——该函数是 `cNetworkComponent::cNetworkComponent()`，`0x1400ac949` 是加载次级 vtable `0x1404d3f00`（41 项）的指令，不是函数入口；dtor bind 实际没有指向析构。必须裁决：改写为 `cNetworkComponent::cNetworkComponent()`/`~cNetworkComponent()` 并修正锚点偏移，或保留为自定义 vtable 锚点并改名/固定语义。
6. **`CoreVm::lua_module()` 角色/签名/平台冲突（高亮）** — `DstSdk.bro:29`；`linux:28`、`win:24`、`imac:19`
   - 旧样本真实符号 `index2adr`（Mi 0x325aa7；Mx 0x100233bdd）；Linux `FUN_0051fe50` 与 W `0x14048a580` 均为 Lua 5.1 `index2adr`（已证）。
   - 但 SDK 把它作为 Lua 模块偏移基准 `lua_module_base`（`SignatureUpdater::create_or_update` 使用它作为 offset 原点），不是按 `index2adr` 调用；且当前 imac 签名 `89 48 08 48 83 47 10 10 C3` 在所给 Mx 样本 **0 命中**。需裁决是改名 `index2adr` 并修正 imac 签名，还是保留为 SDK 自定义锚点名。

### 5.2 其它高亮风险（结论为 RENAME/KEEP 但需实现阶段注意）

- **W `CoreVm::build_type` 过滤器不兼容指针槽**：`VerifyReleaseString`（`NativeModuleHost.cpp:1348`）要求 `candidate.current+7+disp` 处字节直接为 `release`，但当前 W 目标候选 `0x140199d00` 是 `48 8B 05` 读指针 `0x1405bd7d0 → 0x1404ef888 "release"`；当前实现会拒绝全部 8 个候选。需改为解引用/区分 `48 8D 05` 与 `48 8B 05` 或改绑定。
- **imac `CoreVm::macos_version` 过滤器 stub**：`NativeModuleHost.cpp:1364` 恒 `true`；Mx 样本上 `48 8D 05 ?? ?? ?? ?? C3` 有 105 个 distinct targets（含正确 `AppVersion::GetRevisionString` @0x100210855 → `"578406"`），按 `Resolution.cpp:144` 会 `Ambiguous`。需实现真实过滤（6 位数字/版本串）。
- **W 部分锚点是函数内部探针地址**：`NetworkComponent::Serialize` @0x1400ad07b、`ReliabilityLayer::InitializeVariables` @0x1403b065a、`NetworkComponentReplica3Ctor/Dtor` @0x1400ac949、`NetworkTick::*` @0x1401bd158/0x1401bd1a6/0x1401bd122。当前消费者主要取地址/挂 hook；若未来当函数调用需先归一到函数入口。
- **macOS 只有旧版 x64 样本（578406/865）**：当前 Windows 为 2026-12-22 版（`AppVersion::GetRevisionString` = "768999" / `GetDateBuilt` = "752"）；mac 目标验证结论受版本代差限制；`imac.bro` 的 `CoreVm::lua_module` 0 命中即属此类待重取证。
- **`HWBuffer` vtable `[2]` 槽号 ABI 依赖**：MSVC x64 `[0]=deleting dtor, [1]=Init, [2]=TargetType`（W 实测）；Itanium/macOS `[0]=D1, [1]=D0, [2]=Init, [3]=TargetType/pure`（Mi vtable 实测，docs/render-hook-design.md:565-568）。`vtable HWBuffer { [2] ... TargetType(); }` 仅在 Windows ABI 下正确；imac 若使用需 `[3]`。
- **`Replica3::networkID` 字段归属**：A `RakNet::Replica3` ctor 调用 `RakNet::NetworkIDObject::NetworkIDObject()`；`networkID` 很可能继承自 `RakNet::NetworkIDObject`（其 `GetNetworkID() const` 存在 Mi@0x21e1a6），SDK 将其扁平列在 `Replica3` 中需确认字段归属。

---

## 6. 无证据项（`DEFER_NO_EVIDENCE`）与保留自定义接口清单（`KEEP_CUSTOM`）

### 6.1 `DEFER_NO_EVIDENCE`（缺少旧样本原名或当前目标对应依据）

1. `FrameProfiler::PushSingleton()` `DstSdk.bro:20` — 无任何旧样本符号（0 命中）；仅有 L 锚点 `0x44aee0`（语义为 singleton Push 包装），W 无 bind。
2. `FpsRender::notebook_mode()` `DstSdk.bro:37` — 无旧样本符号（`notebook` 三样本 0 命中）；W 锚点 `0x140009960` 唯一但为合成 FPS setter 名。
3. `FpsRender::notebook_config()` `DstSdk.bro:38` — 无旧样本符号；W 锚点 `0x14000a660` 唯一。
4. `NetworkTick::reset_value()` `DstSdk.bro:86` — 无旧样本符号；W 补丁点 `0x1401bd158`（`mov ebx,0xf` 立即数）。
5. `NetworkTick::client_tick_time()` `DstSdk.bro:87` — 无旧样本符号；W 补丁点 `0x1401bd1a6`（立即数 0x64）。
6. `NetworkTick::update_fps()` `DstSdk.bro:88` — 无旧样本符号；W 补丁点 `0x1401bd122`（`mov r12d,0xa` 指令窗口）。
7. 字段项（全部字段名无符号/DWARF 证据；偏移证据见 §3）：`NetworkComponent::vtablePtr`、`Replica3::vtablePtr`、`Replica3::networkID`、`HWBuffer::vtablePtr/stride/count/glBufferID/usageType`、`cEntity::worldPosX/Y/Z`、`EntityLuaProxy::entity`、`BitStream::numberOfBitsUsed/numberOfBitsAllocated/readOffset/reserved0/data/copyData/stackData/tailPad`。
8. 说明：`CoreVm::lua_module()` / `register_debug_getsize()` / `NetworkComponentReplica3*` 等因改名资格/冲突问题已放入 §5 冲突清单，不重复列入本清单；`EntityLuaProxy` 类名虽有旧样本一致证据，但当前目标侧无直接符号锚点（仅 layout），此处记录其目标侧证据边界，不强行升级为 RENAME。

### 6.2 `KEEP_CUSTOM`（本项目自定义 SDK / 宿主包装接口，不强行套用游戏原名）

| 位置 | 自定义符号/接口 |
|---|---|
| `sdk/providers/CoreVmSdk.hpp` | `CoreVmSdk::ICoreVm`、`CoreVmSdk::ClosureReadback`、`CoreVmSdk::GetCoreVm()`（示例中的自定义 provider API） |
| `sdk/providers/FpsRenderSdk.hpp` | `FpsRenderSdk::IFpsRender`、`FpsRenderSdk::GetFpsRender()` |
| `sdk/providers/NetworkRpcSdk.hpp` | `NetworkRpcSdk::INetworkRpc`、`NetworkRpcSdk::Replica3Destructor`、`NetworkRpcSdk::GetNetworkRpc()`（含 `Replica3Subobject`/`GetReplica3Vtable`/`UnwrapNetworkComponentFromLuaProxy` 等自定义适配方法） |
| `sdk/providers/NetworkSimSdk.hpp` | `NetworkSimSdk::INetworkSim`、`NetworkSimSdk::GetNetworkSim()` |
| `sdk/providers/NetworkStatsSdk.hpp` | `NetworkStatsSdk::INetworkStats`、`NetworkStatsSdk::GetNetworkStats()`（示例） |
| `sdk/providers/NetworkTickSdk.hpp` | `NetworkTickSdk::INetworkTick`、`NetworkTickSdk::GetNetworkTick()` |
| `sdk/providers/SimLagCompSdk.hpp` | `SimLagCompSdk::ISimLagComp`、`SimLagCompSdk::GetSimLagComp()` |
| `sdk/providers/*/provider.cpp` | 各 provider 的 `*Impl`、`DS_PROVIDER_MODULE_*` 模块 id（`sdk.core_vm` / `sdk.fps_render` / `sdk.network_rpc` / `sdk.network_sim` / `sdk.network_stats` / `sdk.network_tick` / `sdk.sim_lagcomp`）、`Get*Sdk()` 定义 |
| `sdk/providers/network_stats/ClientPingDecode.hpp/.cpp` | `ds::net_stats::NetStatsLayout`、`PingCallConv`、`decode_net_stats`（自定义解码器；注释中的 `cNetworkClientObject2::UpdateNetStats`、`RakNetGUID` 仅注释引用） |
| `sdk/injector_host/injector_host.hpp` | `InjectorHost::IInjectorHost`、`InjectorHost::GetInjectorHost()` |
| `sdk/injector_host/InjectorHostSupport.hpp` | `ds::plugin::HostServiceType`、`ds::native_host::detail::{TypeMap,FnSig,LuaInvoke}`、`cached_host_slot/bind_host/clear_host/host/is_client/get_bool/get_number/get_string/log/set_error/fail_partial/get_service/provide`、`NetSimStats`（host service 前置声明/自定义服务类型） |
| `sdk/NativeModuleDescriptor.hpp`、`sdk/providers/ProviderModule.hpp` | `DS_PROVIDER_MODULE_1/2`、`native_sdk_descriptor_v6` 等模块描述符宏/结构 |
| `sdk/dst/DstSdk.bro` 中的 `CoreVm`、`FpsRender`、`NetworkTick` 分组命名空间 | 无游戏命名空间符号（0 命中）；作为 SDK 逻辑分组保留（其中具名成员按 §2/§5/§6.1 逐项处理） |

---

## 7. 覆盖率与结论摘要

- 可重现计数口径（逐表/逐行核验；各表存在同一实体重复列行，不将表行数直接相加称为“声明实体数”）：
  - `sdk/dst/DstSdk.bro` 核验表行数：§2.1 类型/枚举/类/命名空间核验表 **16** 行；§2.2 函数/方法/构造析构/虚表槽核验表 **25** 行；§3 字段核验表 **20** 行（20 行均为 `DEFER_NO_EVIDENCE`）。
  - 平台 `.bro` 的 `bind ... = sig(...)` 行数（含跨平台重复）：Linux **8** 行、Windows **22** 行、imac **3** 行，合计 **33** 行；按被绑定声明去重后的唯一目标数为 **24**。
  - `sdk/providers/*` 与 `injector_host/` 中所有游戏侧引用索引均指向 §2.1/§2.2 同名条目（见 §2.3）。
- 结论分布：
  - `RENAME`: G1 原建议条目 **12** 项；按父会话裁决 `msg_ff281120904d`（严格不改任何签名/语义/数值/锚点/ABI/行为）实际实施 **8 组纯改名**（见 §4）；`FrameProfiler::Push()` 仅名称一致、为保签名/ABI 归为保持现状，未实施。
  - `KEEP_MATCHES`: 12 项（`FrameProfiler` 类、`FrameProfiler::Pop`、`cNetworkClientObject2` 类/方法、`HWBuffer` 类/Init/dtor/vtable TargetType、`Batcher` 类/Flush、`cEntity` 类、`EntityLuaProxy` 类；含 `HWBuffer::TargetType` ABI 备注）
  - `KEEP_CUSTOM`: 自定义 provider/host 接口及分组命名空间（见 §6.2）
  - `DEFER_CONFLICT`: 6 类（合计 8 项，见 §5.1：`eUsageType`、`CoreVm::lua_module`、`CoreVm::register_debug_getsize`、`RPC4::Signal`、`ReliabilityLayer::SendBitStream`、`NetworkComponentReplica3` 类/ctor/dtor 共 3 项）
  - `DEFER_NO_EVIDENCE`: 6 个函数/命名空间成员 + 20 个字段项（见 §6.1）
  - `DEFER_OVERLOAD`: 0 项（未发现同一二进制内重载歧义；跨平台实参差异归类到 `DEFER_CONFLICT`）
- **阻塞/冲突**：6 类 `DEFER_CONFLICT`（见 §5.1：高风险枚举值语义冲突 `eUsageType`、跨平台同名不同真实符号 `register_debug_getsize`、跨平台签名分裂 `RPC4::Signal` / `SendBitStream`、不存在类且 ctor/dtor 同址 `NetworkComponentReplica3`、anchor 角色/签名/imac 0 命中冲突 `lua_module`）与 2 项既有过滤器风险（见 §5.2：W `build_type` 过滤器不兼容 `48 8B 05` 指针槽；mac `VerifyMacosVersion` stub 导致 105 候选歧义）。
- 报告生成时 `git status --short` 为空（未修改仓库文件，未写 Ghidra 数据库）。

---

## 8. 按实际消费点分平台 A/B 分类与原型/布局核验摘要

- 依据：P1 只读审计（按实际消费点分平台分类，证据取自当前 Windows 客户端 PE `TimeDateStamp 0x6b29dc29`、当前 Linux r768999 专用服/客户端 ELF、旧 macOS x64/i386 与 Android 2.3.1 交叉样本）。P1 轮仅补充注释；**P2b 轮已按用户批准（`msg_8d843c371bbd`）实施 §8.3.1 的 4 项修正**，其余项维持原状/暂缓（见 §8.3.2）。
- **SDK 契约 ABI 变化**：`AppVersion::GetBranch` 签名、`eUsageType` 枚举值、`cEntity` 字段偏移（Windows/Linux）均属公开生成头文件契约；所有依赖 `DstSdk.hpp`/`DstSdkDigest.hpp` 的插件、provider 与宿主**必须重编**，旧二进制不能与新 `DstSdkDigest` 混用。
- 分类口径：
  - **A（纯 Hook/定位/取址锚点）**：仓库代码只取地址做 `Interceptor::attach`/`replace`（不回调原函数）、指令/字节解码、偏移基准、立即数补丁或非空检查；**从不调用原函数**，占位原型不可用于直接调用。
  - **B（实际调用或真实布局/枚举依赖）**：直接调用、经函数指针或 Hook 原函数 trampoline 回调调用；或真实读写、`offsetof`/`sizeof`、枚举语义依赖。

### 8.1 类别 A（共 17 个符号，仅注释；不改原型/锚点）

类别 A 逐个展开为 **17 个符号**（`DstSdk.bro` 中逐个/分组已就近注释；占位原型均不可用于直接调用，仓库从不调用原函数）：

| # | 符号 | 绑定平台 | 实际消费用途 | 真实现状/备注 |
|---:|---|---|---|---|
| 1 | `FrameProfiler::Push` | Linux / Windows | Hook 替换锚点（raw jump，不回调原函数） | 真实成员 ABI 已在当前 Linux/Win 核验（this+3）；占位原型不可调用 |
| 2 | `FrameProfiler::PushSingleton` | Linux | Hook 替换锚点（raw jump，不回调原函数） | 仅 Linux 绑定；占位原型不可调用 |
| 3 | `FrameProfiler::Pop` | Linux / Windows | Hook 替换锚点（raw jump，不回调原函数） | 真实成员 ABI 已在当前 Linux/Win 核验（this-only）；占位原型不可调用 |
| 4 | `cNetworkClientObject2::UpdateNetStats` | Linux / Windows | `decode_net_stats` 锚点 + attach listener | 顶层函数锚点，不调用原函数 |
| 5 | `CoreVm::lua_module` | Linux / Windows / macOS | 仅作 `lua_module_base` 偏移原点 | 旧样本真实名为 `index2adr(lua_State*,int)`；**imac 绑定在可用 macOS 样本 0 命中** |
| 6 | `CoreVm::register_debug_getsize` | Linux / Windows / macOS | 取址交 `FastHook::Install` 整函数替换 | Linux/Win 真实为 `luaopen_getsize(lua_State*)`；旧 mac 样本命中 `debug_getsize(lua_State*)`（不同符号） |
| 7 | `lua_setexecutionerror` | Linux / Windows | 取址交 `DecodeExecutionErrorStorage` 解码指令窗口 | 真实 C 原型 `void(const char*)`，从不调用 |
| 8 | `FpsRender::notebook_mode` | Windows | 运行期 MOVSS 位移补丁锚点 | 无原函数 trampoline；占位原型不可调用 |
| 9 | `FpsRender::notebook_config` | Windows | replace 为 no-op gate 的地址锚点 | 无原函数 trampoline；占位原型不可调用 |
| 10 | `cNetworkComponent::Serialize` | Windows | 函数内探针 attach listener | 真实成员 `Serialize(SerializeParameters*)`，不调用原函数；占位原型不可调用 |
| 11 | `RakNet::RPC4::Signal` | Windows | attach probe + `ResetNextRpcInfo` 改写第 3/4/5 显式参 | 当前 Windows 实测 this + 8 显式参、无 `cNetworkManager*`；Android 2.3.1 多 1 参；占位原型不可调用 |
| 12 | `RakNet::ReliabilityLayer::InitializeVariables` | Windows | 函数内非空/顺序检查锚点（未 attach/调用） | 非函数入口，不可调用 |
| 13 | `NetworkComponentReplica3::NetworkComponentReplica3` | Windows | `cNetworkComponent` 构造函数内加载次级 vtable 的指令探针 | 不存在该 C++ 类；ctor/dtor 解析同址；仅 ctor 地址用于反汇编取 vtable；不可调用 |
| 14 | `NetworkComponentReplica3::~NetworkComponentReplica3` | Windows（dtor alias 无消费） | 与 ctor 同绑同址，无实际消费点 | 不存在该 C++ 类；占位原型不可调用 |
| 15 | `NetworkTick::reset_value` | Windows | 函数内立即数补丁点 | 非函数入口，不可调用 |
| 16 | `NetworkTick::client_tick_time` | Windows | 函数内立即数补丁点 | 非函数入口，不可调用 |
| 17 | `NetworkTick::update_fps` | Windows | 函数内立即数/指令窗口补丁点 | 非函数入口，不可调用 |

### 8.2 类别 B（当前目标已核验一致；仅补充注释的项）

| 符号/项 | 平台 | 核验结论 | 注释说明 |
|---|---|---|---|
| `RakNet::ReliabilityLayer::SendBitStream` | Windows | **一致，未改**：当前 Windows this + 5 显式 = 6 参、第 6 参 64 位时间均被读取 | Android 旧样本少 1 显式参（无 `RakNetRandom*`），不支持该目标 |
| `HWBuffer` vtable `[2] TargetType()` | Windows | **一致，未改**：MSVC 槽 [2]（[0] dtor/[1] Init） | Itanium/macOS ABI 槽为 [3]；仅 Windows 消费 |
| `cNetworkComponent::vtablePtr` | 三平台契约 / Win 运行期 | 偏移 0x20 一致 | 实为 +0x20 次级 Replica3/cNetworkReplica 子对象 vptr，非主 vtable |
| `RakNet::Replica3::networkID` | 三平台契约 / Win 运行期 | 偏移 8 一致 | 实际归属基类 `RakNet::NetworkIDObject`，扁平布局保留 |
| `EntityLuaProxy::entity` | 三平台契约 / Win+Linux 运行期 | 偏移 0 一致 | 完整真实类型另含 +8/+0x10/+0x14 字段，SDK 仅建模 `entity@0` |
| 其余 B 项（`AppVersion::GetRevisionString`、`ReliabilityLayer`/`HWBuffer` 析构、`Batcher::Flush`、`HWBuffer` 字段布局、`RakNet::BitStream` 布局） | Linux / Windows / macOS | 原型/布局/调用方式已在 P1 核验 | 保持未改；`AppVersion::GetBranch` 签名、`eUsageType` 枚举值与 `cEntity` 偏移已按批准在 §8.3.1 实施；macOS `GetRevisionString` 仍见 §8.3.2 |

### 8.3 已实施修正与剩余风险（来自 P1 §5.2-C）

#### 8.3.1 已按用户批准（`msg_8d843c371bbd`）实施（P2b）

| # | 项 | 实施内容 | 验证 / ABI 影响 |
|---:|---|---|---|
| 1 | `AppVersion::GetBranch` 签名 | `GetBranch(void* self)` → `GetBranch()`；同步 `DstSdk.bro`、`DstSdk.linux.bro`、`DstSdk.win.bro`、`NativeModuleHost.cpp`、`plugin_core_vm.cpp`、`base_consumer.cpp`、`DstSdk.alt.linux.bro`；调用点改为无参函数指针调用 | SDK 契约 ABI 变化；依赖方必须重编 |
| 2 | Windows `VerifyReleaseString` 指针槽 | 新增 `ds::platform::verify_release_string_candidate`（`PlatformModuleLayout.hpp`）：`48 8D 05` 校验直接 RIP 相对 `"release\0"`；`48 8B 05` 先校验槽在可读范围，再解引用槽内绝对指针（按 `image_base` 反算 RVA）并校验字符串在可读范围且等于 `"release\0"`；越界/非可读一律拒绝；Linux 仍为 `48 8D 05` 直指 | `test_native_platform_layout.cpp` 覆盖 LEA 直指、MOV 指针槽、`"dev"`/`"768999"` 反例与越界槽；Windows 8 个候选应筛出 `0x140199d00` |
| 3 | `eUsageType` 4 项枚举名错位 | 修正为 `DYNAMIC_DRAW=12`、`DYNAMIC_READ=20`、`STATIC_COPY=33`、`STREAM_COPY=34`（`STATIC_DRAW=9`/`STREAM_DRAW=10`/`STATIC_READ=17`/`STREAM_READ=18`/`DYNAMIC_COPY=36` 不变） | 公开枚举值 ABI 变化；仓库当前仅消费 `STREAM_DRAW=10`，无行为变化；依赖方必须重编 |
| 4 | `cEntity::worldPosX/Y/Z` 平台偏移 | Windows 改为 `0x200/0x204/0x208`，Linux 改为 `0x1e8/0x1ec/0x1f0`；macOS 保持 `0x1f0/0x1f4/0x1f8` 并加不猜测注释 | 结构体布局 ABI 变化；`plugin_sim_lagcomp` 及依赖方必须随新 `DstSdk.hpp` 重编；Linux 哨兵测试断言精确读写 `0x1e8/0x1ec/0x1f0` 且相邻 `0x1e4`/`0x1f4` 哨兵字节完全不变 |

#### 8.3.2 仍暂缓 / 未核实项（原因与剩余风险）

1. **`HWBuffer::Init` 返回类型 `void` → `bool`（暂缓）**：当前 Win/Mac/Android 三样本均证 `glGetError()==0` 语义，但 SDK 与 hook 现为 `void`，改动涉及 Hook 策略（trampoline/返回值传递）与公开 ABI，超出本次批准范围；剩余风险是若后续按 `bool` 语义接入返回值判断会误判，接入前须重新裁决并重编依赖。
2. **macOS `GetRevisionString` 解析风险（暂缓）**：`imac.bro` 模式在旧 x64 样本有 105 个候选，`VerifyMacosVersion` 恒真，且当前无 macOS 目标可重验；绑定未改动，剩余风险是 macOS 上可能解析到错误函数，需有新样本后补强过滤器。
3. **macOS `cEntity` 偏移未核实（暂缓）**：当前 macOS 目标缺失，`imac.bro` 保持 `0x1f0/0x1f4/0x1f8` 并标注不猜测；剩余风险是若真实布局与旧样本不同，macOS `plugin_sim_lagcomp` 仍可能读写错位，待有符号目标重验。
4. **`CoreVm::lua_module` imac 绑定 0 命中（暂缓）**：旧 macOS x64 样本原始扫描 0 命中，需新锚点或自定义名/行为决策；保持现状，剩余风险是 macOS `lua_module` 锚点无法解析。
5. **`CoreVm::register_debug_getsize` 跨平台同名不同真实符号（暂缓）**：Linux/Win 为 `luaopen_getsize`，旧 mac 为 `debug_getsize`；是否拆平台名或修 imac 绑定待裁决；当前仅注释说明。
6. **`NetworkComponentReplica3` 命名与同址锚点（暂缓）**：类不存在、ctor/dtor 同绑 `cNetworkComponent` ctor 内探针指令；改锚点/类名/析构绑定会改变 vtable 解析，待裁决。
7. **`RPC4::Signal` / `SendBitStream` 类型精确化与字段归属建模（暂缓）**：当前行为已兼容（Signal A 仅注释、SendBitStream B 已一致）；改真实类型名或改基类/嵌套结构会改变公开契约 ABI，待裁决；字段归属仅注释。
