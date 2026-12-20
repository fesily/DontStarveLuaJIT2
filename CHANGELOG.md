# 更新日志

> 只写用户能观察到的变化：玩到什么、哪里不再出错、模组或插件作者需要改什么。实现、构建与测试细节见 git 历史。
> 新条目从顶部插入

## 未发布

- 原生 SDK 的 CMake 目标改用 `native_sdk_*`，编译器目标和命令从 `dst-sdk` 改为 `native-sdk`，命令行参数不变。`src/ModuleHost` 保留 `dst_module_host` 链接别名。

- 新增 **macOS x86_64 构建/运行支持（自编译 Mod 包）**：`CMAKE_OSX_DEPLOYMENT_TARGET=13.3` 固化所有产物 minos（否则按宿主 SDK 打戳，老系统拒绝加载）；`x64-osx-custom` 补 `VCPKG_OSX_ARCHITECTURES=x86_64`（否则 vcpkg 端口静默编成 arm64）；`cmake/ports/curl` overlay + `fmt` 11.2.0 override；`3rd/lua51original/cmake/dist.cmake` 的 `USE_RPATH` 块在 Apple 上关闭（CACHE FORCE 会把 `@executable_path/../lib` 和 `$ORIGIN` rpath 泄进所有后续 target）；`Findkeystone` 认 `.dylib`；`Injector` 的 rpath 改 `@loader_path`，libsteam_api 转到 `@executable_path/../Library`（单一 Steam API 状态）；`tools/setup_frida_gum.py` 的链接行补 `-mmacosx-version-min` 并纳入指纹；`tools/steam_env.py`/`deploy_mod.py`/`update_steam_paths.py` 统一识别 macOS bundle 的 `<app>.app/Contents` 游戏根。

- 修复 **macOS 运行期定位与边界**：`lua_signature_base()` 由 `core.vm.lua_module` anchor 推出 DB 基址（锚在镜像内部，运行时与 `tools/Creater` 同一规则）；`CoreVmSignatures` 增加 `decode_rip_lea_target` 读内嵌版本串；`SignatureJson::current_version` 只缓存正结果（进程启动早期的扫描失败不再钉死整个进程）；`MemorySignature::scan` 按可读段扫描并拒绝坏区间（Mach-O 逻辑 `.text` 跨保护段）；`Signature::scan_by_short_body` 校验 train 地址在参考镜像内；`PackagedModule` 对 Mach-O 做头部校验；`plugin_network_entity` / `GameNetwork` 的 cNetwork 实体通道在非 Windows 上不注册（Lua 面已有 `ctx.is_windows` 守卫）；Windows 专属的 `realloc(p,0)` 断言改成跨平台契约；`test_packaged_module` / `test_plugin_path` 用 `_NSGetExecutablePath` / `weakly_canonical` 适配 macOS。

- 新增 **`src/lua51/build_lua51_macos.sh`：参考 `Mod/deps/liblua51.dylib` 的固定配方（Homebrew clang-14 `-Os -fomit-frame-pointer -fno-strict-aliasing -DDST`）**并重建该文件——沙盒扫描用它做训练库，MK-OBJ 无 `.comment`，工具链由锚点代码生成扫描定出。

- 修复 **`./binary` 启动时模块路径解析失败**：`ModuleSections::get_module` 直接用调用方给的字符串比对 gum 的模块路径，而 `_NSGetExecutablePath()` 对 `./dontstarve_steam_1` 这类启动方式返回 `<dir>/./dontstarve_steam_1`，与 `<dir>/dontstarve_steam_1` 不等，于是 `lua_signature_base` 按契约失败关闭（日志：`cannot resolve the module's __text for '.../MacOS/./dontstarve_steam_1'`）。现在先 `std::filesystem::path{path}.lexically_normal()` 再比较；`test_macho_function_discovery` 增加了 `<dir>/./<binary>` 用例（变异验证：去掉归一化后在该 REQUIRE 处失败）。

- 修复 **macOS 上命令行选项整体失效**：`get_cmd()` / `get_cmds()` / `GamePaths::utf8_command_line()` / 壳的 `production_cmdline_tokens()` 都读 `/proc/self/cmdline`，而 Darwin 没有 `/proc`，于是所有 `-key=value` 静默回落到默认值——`-force_enable_mods=`（测试 harness 的客户端注入靠它）、`-lua_vm_type=`、`-DST_Master`（`server_is_master()` 永远为假）、`-enable_lua_debugger`、`-ugc_directory` 全部无效，且 `get_cmd()` 在空串上还调用了 `pop_back()`（UB）。新增 `util/DarwinCmdline.hpp`（自身 argv 走 `_NSGetArgv/_NSGetArgc`，其它进程走 `sysctl(KERN_PROCARGS2)`，header-only 以便壳的静态库共用），四处改为调用它，并去掉 `get_cmd` 里跨 pid 复用的 static 缓存。直接后果：`plugin_client_inject_smoke` / `plugin_client_host_smoke` 由失败转为通过（此前探针 mod 从未被加载，日志里连 `Mod not found` 都没有）。新增 `test_host_cmdline` 覆盖“argv 选项必须可见”，变异验证：还原旧行为后该测试在 `REQUIRE_FALSE(tokens.empty())` 处失败。

- **变更**：Linux 补上 `AppVersionDevPatch` 的引擎分支补丁。`core.vm.build_type` 在 linux-x64 上以 `48 8D 05 ?? ?? ?? ?? C3` 匹配、按 lea 目标的 `"release"` 字符串过滤（每份二进制约 190 个同形字面量 getter），再由 FDE 取函数入口；`GetBuildType` → `"dev"` 的替换在 Windows 与 Linux 编译；macOS 没有该访问器，`AppVersionDevPatch` 在那里保持注入器侧语义（`modconfiguration_*_dev` / `modindex_dev`），不会发起签名解析。`engine_reports_dev_build` 同样只在 Windows/Linux 读取引擎值，macOS 直接返回 false。顺带修复 FilteredLowest 条目被 `host_resolve_hook` 以多命中拒绝、以及缓存从最低的未命中候选推导 target 的问题（验证通过的候选记为 `raw_hit_rvas[0]`）。验证：linux 客户端/专用服（765779）`signature_updater update`/`check` 均为 `status=resolved cache=ok`（192/190 命中），专用服真机日志 `patched GetBuildType ...` 且引擎读取 `modindex_dev`（对照运行读取 `modindex`）；`linux_signatures_{client,server,cache_*}`、`enabled_dst_mods`、`signature_provider_registration` 通过。

## 3.6.1

- **修复**：原版引擎已删除的系统级函数（`os.execute`、`os.exit`、`os.getenv`、`os.remove`、`os.rename`、`os.setlocale`、`os.tmpname`、`io.popen`、`io.tmpfile`）不再对游戏和模组暴露，`package.loadlib` 也无法借 `luaopen_os`/`luaopen_io` 重建；注入器在 VM 初始化时给原版 Lua 补上 `os.getenv`（LuaJIT 本就有），随后由注入表面与 LuaJIT 走同一段处理把它连同另外六项从共享表剥离、只授予受准入插件的运行环境（原版 Lua 下引擎本就没有另外六项，插件环境只补回 `os.getenv`；内置诊断脚本因此不受影响）；`io.popen`/`io.tmpfile` 则对任何环境都不再提供（注入器自有的 `io2` 服务另有同名接口，只授予受准入插件）。独立 Lua 5.1 形态在库注册层同样裁剪这几个函数。

## 3.6.0

- **修复**：集群里开启「延迟补偿」后，客户端与专用服会停在加载界面、进不了世界（本模组被引擎整体禁用）。现在该选项可以正常使用。

- **修复**：模组装好但原生注入器没跑起来时（`-DontStarveInjectorDisable`、装完没执行 install.bat/.sh、安全模式跳过注入），原来会 `MOD ERROR` 并让引擎反复重启；现在只显示一条安装提示，游戏用原版 Lua 正常开局，世界生成阶段也不再崩溃。

- **修复**：用原版 Lua（`lua_vm_type=game`）的客户端在开发分支版本上整包加载失败、所有模组被禁用；现在可以正常加载。

- **修复**：开启「顶点缓冲池」后内存随游玩时长持续上涨；池的总预算超限时也不再只腾出一个缓冲就放行，单个超预算的缓冲直接不入池。

- **修复**：Linux 上预加载壳与注入器共用同名只读数据，进程启动即崩溃。

- **修复**：「网络实体」选项此前只改界面，关掉后仍会包装生成逻辑；现在关闭即真的不生效。`fps.render`、`debug.profiler` 也不再出现「界面说受选项控制、实际恒开」。

- **修复**：状态交接后，网络同步、存档分支、延迟补偿这几个内置插件读不到注入器接口而静默失效。

- **修复**：运行中把 VM 从原版 Lua 切到 LuaJIT 后，依赖 LuaJIT 的插件会被永久禁用（功能静默消失）；现在按每次加载时实际的 VM 判断。

- **修复**：声明 `luajit_compatible` 的模组通过 `GLOBAL` 声明新全局会被 strict 拒绝，`rawget`/`rawset` 对 `GLOBAL` 的读写也落不到真实全局表。两处都按原版行为对齐了。

- **修复**：`string.dump` 在转换桥缺失时静默返回 LuaJIT 字节码（可被模组当成指纹），现在给出明确错误；`loadstring` 拒绝预编译 chunk 时的文案与 chunk 名也与原版 PUC 5.1 一致。

- **变更**：全局内存分配换成 mimalloc（默认开启，`DS_ALLOC_SHIM=off` 关闭），降低分配开销与碎片。

- **变更**：模组的 `string.dump` 返回真实 PUC Lua 5.1 字节码；不再按模组记录或拒载，`unsafedata/luajit_mod_blacklist.json` 不再产生。

- **新增**：`jit.puc_dump_clear()` 可按需释放为 `string.dump` 保留的源码；本模组在每个世界 30 秒后自动调用一次，长时间游玩的内存占用更低。清理之前编译的函数之后再调用 `string.dump` 会得到 `source unavailable`。

- **变更**：插件清单统一为包根的 `modinfo.lua`（一个包一份清单），模块 ABI 升到 3；清单与实际安装内容不符时不会覆盖已装文件，旧 ABI 的插件需要重新构建。阶段、依赖与冲突只从清单读，写错 id 空间在配置期就报错。

- **变更**：插件加载统一由一份启动计划决定：模块在所属包的第一个原生阶段才映射（每进程一次），每个 state 的 Lua 阶段按清单各执行一次；身份冲突按 mod 名排序仲裁，输家两个面都不加载。

- **变更**：外部插件包改为「一个 mod 目录 = 一个插件」，`<mod>/plugins/` 不再被扫描（发现时给一条告警）；Lua 面在宿主 mod 的授权环境里加载，并可拿到注入器接口。

- **变更**：`network.sim`、`sim.lagcomp`、`render.*` 只随 Windows 构建发布；Linux/macOS 上不再出现这些插件（此前在该平台也无法加载），部署时会清掉旧目录。

- **变更**：`require`/`kleiloadlua` 的文件重定向改在 C 入口完成，Lua 侧看不到包装（`debug.getinfo` 仍是 `C`，registry 里没有补丁记录）。

- **新增**：安装脚本支持预览包：`-Pr`/`--pr`、`-Branch`/`--branch`、`-Tag`/`--tag` 与 `-Channel pr-<N>`。默认与 preview 通道不会安装未合并分支的预览包。

- **移除**：`HideGlobalJIT` 选项。隐藏 `jit` 现在只取决于模组是否声明 `luajit_compatible`；旧配置里残留该键会被忽略。

- **变更（源码构建）**：LuaJIT 子模块与原版 Lua 5.1 源码移到 `3rd/`；已初始化过子模块的旧克隆需要执行 `git submodule sync --recursive && git submodule update --init --recursive`，并清掉旧的构建产物目录。

## 3.5.4

- **修复**：工坊模组里的文件经 `dofile`/`loadfile`/`io2` 打开时，路径被拼成 `<内容根>/<id>/<id>/<文件>`，指向不存在的目录——专用服表现为 `cannot open ../mods/workshop-<id>/main/...: No error`，随后该模组（如「岛屿冒险 - 核心」）被引擎禁用。现在只拼接 ID 之后的相对段。

- **修复**：LuaJIT 下 `dofile` 走注入器自己的路径规则，而 `io`/`modimport` 走引擎的文件访问，同一个文件名两套规则（上一条正是这样咬到 `dofile`）。现在 LuaJIT 状态的 `dofile` 用与引擎等价的实现：chunk 名、hashbang 与预编译 chunk 的拦截文案、读取通道都一致；`loadfile` 保持引擎行为。

## 3.4.3

- **新增**：模组调用 `string.dump` 会被按调用者记录并拒绝加载：命中后立即报 `[luajit] Mod '<name>' is incompatible with LuaJIT`，文件夹名写进 `unsafedata/luajit_mod_blacklist.json`；下次加载该模组时 `modmain.lua`/`modworldgenmain.lua` 被拒绝、其余脚本换成空 chunk（代码绝不执行），`modinfo.lua` 仍可读。引擎与控制台自己 dump 不受影响。后续版本改为返回真实 PUC 5.1 字节码，见「未发布」。

- **变更**：安装入口改为「覆写 marker」而不是删掉整个 `unsafedata` 目录：四个安装脚本把本次安装的模块绝对路径写进 `data/unsafedata/ds_luajit_injector.path`，上一次安装或另一个库留下的固定点再也抢不过它，也不再顺带清掉用户的 `luajit_plugins.json`。自检把 marker 缺失、内容不是本次安装、指向不存在的文件都判为失败；Linux 下用 root 安装会把新建目录与 marker 交还给游戏用户。

- **修复**：`-ugc_directory` 指向自定义工坊目录时，壳不再同时扫描 Steam 默认目录；此前该值被当成内容目录直接拼接，永远不命中。

- **修复**：安装路径含非 ASCII 字符时插件全部丢失、或找不到 Injector（Windows 上环境变量与 `-ugc_directory` 经 ANSI 代码页解码成乱码）。现在统一按 UTF-8/宽字符读取，Lua 侧也从同一个 native 根列出并装载插件。

- **修复**：注入 repo 的 `Injector.dll` 却仍加载工坊或存档配置里另一套 `plugin_*`（改 `Mod/plugins` 没效果、插件与注入器版本错配）。插件根现在唯一解析，显式指向错误目录直接报 `no plugin root`，不再回退到别的安装。

- **修复**：客户端 `render.shadow` 剪影路径在当前构建上失效（日志 `silhouette helper Rel32 failed`，剪影永久关闭）；偏移已按新构建改正。

- **修复**：包布局下插件一个都加载不了——候选路径被写成 `<plugins>/<stem>.dll`，每个包目录都 `candidate=0`；现在按 `<plugins>/<stem>/<stem>.dll` 查找。

- **修复**：2026-11-06 游戏更新后四条特征码失配：RPC 探针静默不安装、实体通道整块被跳过、影子相关偏移读错。已按新构建改为唯一命中。

- **修复**：Windows 客户端/专用服不再把引擎的执行错误槽交给替换后的 VM（新构建特征码 0 命中，`lua_setexecutionerror` 系列退化成 no-op，错误信息显示不出来）；现在重新定位并按寄存器来源解码，任一校验不过仍 fail closed。

- **修复**：专用服冷启动多烧一轮原版 Lua（模组日志 `need restart`，每次多跑约 55 秒）：`lua_vm_type` 的环境变量、modinfo 默认值、`modoverrides` 三路同时失效并降级到游戏默认 VM。现在 VM 三个键由级联 schema 一次产出；附带语义变化——`core.vm` 缺席时 `DisableJITWhenServer=true` 现在真的会 soft-skip。

- **修复**：Linux 下 `network.stats` 在 762172 构建上锚点失配（日志 `network.stats.update_net_stats is missing`），插件不生效；pattern 与解码规则按新函数体重写。

- **修复**：按 README 把模组装进 `mods/Luajit` 后注入器扫描不到、游戏只弹「当前 luajit 模组未成功安装」（Linux/macOS 大小写敏感，boot log 只留一句 `resolve: FAILED`）。别名补上 `Luajit`/`Luajit2`/`dontstarveluajit2`，README 示例改为 `DontStarveLuaJit2`。

- **修复**：开启 LuaJIT 后启动即崩（`lua_gc` 里跳到 `0x56415741fa1e0ff3` 这类非规范地址）：调试器插件导出的 C 函数与 LuaJIT 侧同名数据变量冲突，VM 自己的引用被解析到函数代码地址。回调改名，VM 侧同类可写数据符号在 ELF 上改为 `protected`，从此与加载顺序无关。

- **修复**：Klei 存档根下有 ANSI 代码页转不了的文件夹名时，专服一启动就退出（`0xE06D7363`，错误 1113）。owner 目录扫描不再窄化路径、坏条目只记一条警告，配置读写改用宽路径，这种目录下的配置也能正常读写。

- **移除**：`AlwaysEnableMod` 选项及配套配置读写；改为 `force_enable_mod.lua`——注入器在时，客户端与创建世界页面的 LuaJIT 复选框保持勾选并灰显，仍允许游戏因崩溃或不兼容禁用模组。

- **变更**：`install.bat` 装好壳后会删除包内「存在 `.pkg` 孪生」的旧规范名 DLL（`bin64\` 与没有孪生的文件不动），避免旧副本比孪生旧导致加载到过期模块。

## 3.4.1

- **修复**：手工或 Steam 换掉 `.pkg` 后对应 DLL 不更新（必须先手动删掉同名 `.dll` 才生效），且同尺寸重建被误判成同一构建；现在加载前一律按 PE 时间戳比较并刷新。

- **新增**：进程级日志级别开关 `log_level`（环境变量 `log_level=info` 或 `-log_level=info`，取值 `trace|debug|info|warn|err|critical|off`；无法识别的值报错并保持默认，不会把日志静默关掉）。启动日志改为追加，上一次失败的证据不会再被下一次启动清空。

- **修复**：首次启动生成特征码失败时只看到「进度条 0% → 窗口消失 → 进程退出」，既没有错误文本也没有转储；现在错误先写日志再弹前台窗口，意外异常也走同一条失败路径。

- **修复**：所有 Lua 插件静默失效（改了 `TargetRenderFPS` 仍是 60fps，日志只有 `plugin system disabled: package discovery failed`）：包列表被当成 userdata、`MODROOT` 是引擎路径而非磁盘路径。两处都修好，工坊项里的插件也能被发现。

- **移除**：`ForceDisableTailCall` 选项——5.1 尾调用帧语义已由编译期无条件提供；残留配置键按未知键忽略。

- **变更**：加密模组检测强制开启并直接关 JIT：删除 `AutoDetectEncryptedMod` 选项，命中的模组加载出的每个 chunk 都禁用 JIT；声明 `luajit_compatible` 的模组不受影响。

- **移除**：`SlowTailCall` / `AnyModDisableTailCall` 两个选项——它们只是把名字写进一张没人读的表，实际不生效。

## 3.4.0

- **修复**：同一套插件被两个搜索根各加载一次导致启动崩溃（`0xC0000374`）；现在按插件名只处理一份，后一个根打日志跳过。

- **变更**：开发部署改为复制，不再用软连接：`cmake --install` 结束时把包写进游戏实际加载的 mod 目录（工坊项优先），并把壳复制进游戏 `bin64`。Steam 更新或 `--push-content` 不会再写进源码树。

- **修复**：开启 LuaJIT 后无法拆解/编织皮肤（界面只显示「Failed to contact Klei Servers」）：客户端按 PUC 5.1 的布局逐帧取 chunk 名来校验物品调用栈，LuaJIT 下每帧都变成 `[**untrusted**]`，校验必然失败。两个取/设 chunk 名的函数按定制 Lua API 纳入替换管线，校验恢复正常。

- **修复**：Linux/macOS 包因引用 Windows 专用插件而整个插件注册表中断（所有插件丢失）；插件清单改为按盘上内容发现，单个坏包只记日志、不再拖垮其余。

- **变更**：创意工坊改为「发布名 ≠ 加载名」：上传 `<名>.pkg`，运行时在 `LoadLibrary` 前按 PE 构建戳生成规范名。被映射的 DLL 不再出现在清单里，Steam 更新工坊项不会再卡在旧版本。

## 3.3.2

- **修复**：崩溃哨兵与 `luajit_config.json` 和 Klei 的 mod io 沙箱不同根（模组只认存档目录下的相对 `unsafedata/`，注入器却按 `<游戏>/data/unsafedata` 读写），模组的清理永远清不到哨兵，于是「崩溃后跳过注入」长期命中：注入被永久跳过、`GameInjector` 为 nil，用户只看到「模组未安装」。现在两侧同根，哨兵改为只跳过一跳，崩溃后的重试弹窗恢复。

- **变更**：`install.ps1` 目标目录工坊优先：游戏所在库有 `steamapps\workshop\content\322330` 时装进 `…\3444078585`（订阅者实际加载的目录），只有该目录不存在时才退回 `<游戏>/mods/<目录>`。

- **变更**：`install.ps1` 覆盖文件前先过强杀授权：检测到游戏或专服仍在运行时打印进程名与 pid 并询问，只有输入 `y`/`yes` 才结束进程；非交互环境整体中止且磁盘无任何改动（`-AllowKill`/`DSJ_ALLOW_KILL=1` 跳过询问）。

- **新增**：`install.ps1` 按系统显示语言自动中/英输出，词条在 `install.zh.json`，取不到或词条不全时回退英文。

## 3.3.1

- **修复**：Linux 专服启动即退出（`nucleus_analyze_file(lua51) failed`）：CI 镜像没有 `binutils-dev`，发布包里的加载器没有任何 BFD 支持。Linux 改为内置 ELF64 加载器，生成的函数表与 BFD 路径逐条一致。

- **修复**：glibc ≥ 2.41（Ubuntu 25.04+/WSL2）拒绝加载需要可执行栈的 `libfrida-gum.so`，游戏启动即失败；改为 `-z noexecstack` 链接。

- **变更**：注入失败信息带上加载器自身原因（`nucleus load_binary failed: <path> (<reason>)`），不再只给一句无细节的包装串。

## 3.3.0

- **新增**：Windows 下可把 LuaJIT trace 符号发布到 Microsoft-JScript ETW provider（运行时默认关闭，用 `require("jit.profile").etw(true)` 开启，`etw()` 查询）。开启后 WPA/PerfView 能把落在 trace 机器码里的采样解析成 `LuaJIT::TRACE_<n>::<chunk>:<起始行>`；关闭时立即上报卸载并停发。

- **修复**：`render.angle` 的 Vulkan 后端下 Steam 覆盖层不可用/卡死（覆盖层激活后呈现报错，渲染线程在 ANGLE 错误日志路径上无限阻塞，画面刷 `framebuffer not complete`）。现在禁用 ANGLE 的 `supportsSwapchainMaintenance1`，回到经典呈现路径，也不再改写用户的 Vulkan 环境变量。

- **修复**：`dump_lua_mods` 对 `loadstring`/buffer 加载的 chunk 落盘失败或落到非法文件名；加密模组只能 dump 出源码尾部（同一 `lua_load` 内按切片喂入并重入）。现在完整源码一次落盘，无法映射到文件的 chunk 统一写 `thunk.lua`，写文件也用二进制模式。

- **新增**：CI 发布独立调试符号包 `windows_symbols.zip`（PDB 不进 mod 包、也不进工坊），解压后加进调试器符号路径即可解析发布版模块；Linux 的 `.so` 本就带 DWARF，不需要符号包。

- **变更**：`dev_init` 初始化时顺带写 `<游戏>/bin64/steam_appid.txt`，不再需要按调试文档手工创建。

## 3.2.2

- **变更**：`install.bat` / `install_linux.sh` 收敛为「只装壳」：只把 `Winmm.dll` / `libInjector.so` 放进游戏目录并改写启动器，不再迁移 mod 文件、不再清理游戏目录里的旧 DLL（包根下带 `.pkg` 孪生的规范名 DLL 仍会被删）。重复运行结果不变。

- **修复**：Windows 发布包此前实际是 Debug 构建（工作流里变量展开成空串，`cmake --config ""` 静默回退 Debug），性能与运行时库都不对，而清单仍标着 `RelWithDebInfo`。现在按目标配置构建，并校验安装产物与构建产物逐字节一致。

## 3.2.1

- **新增**：一行式安装 `install.ps1`（Windows，`irm … | iex`）与 `install.sh`（Linux，`curl … | sh`）：自动挑最新 release/preview、定位游戏目录、解包并调用包内安装脚本，最后覆写注入器 marker。

- **新增**：注入可诊断化：壳每次启动把解析来源、模块路径、加载与导出结果写进 `<游戏>/data/unsafedata/ds_luajit_boot.log`；`install_linux.sh` 结束时自检壳/真实模块/marker 并打印 `[CHECK]` 结论，另有 `install_linux.sh selftest` 跑一次真实链路。

## 3.2.0

- **新增**：插件管理器加跨进程插件树锁：客户端与 Master/Caves 同时启动只做一次更新检查，不会并发写插件树；等待中的安装最多等 30 秒后在锁内重建计划。

- **变更**：插件安装只接受包布局（`plugins/<stem>/<stem>.<ext>`），扁平模块不再被识别（loader 忽略并告警）；某成员被占用时整包一起进待更新，避免「新 Lua 面 + 旧模块」。

- **变更**：清单与包内 meta 增加 `build_config` 构建戳，不兼容的资产（如 Debug 与 Release 家族）在下载前就被拒绝。

- **修复**：加密模组（风雪/daxsg 家族，如《神话书说》）让服务器世界生成卡死/崩溃：其加载器探测 `require("jit")` 后在 LuaJIT 下走坏路径。新增 `modworldgenmain.lua`，只在真正的世界生成状态里隐藏 `jit`。

- **修复**：顶点缓冲池与显式 ANGLE 后端（如 `AngleBackend=vulkan`）同时开启时画面错乱；GL 入口点改从引擎自身的 `libGLESv2.dll` IAT 槽解析，槽位不可用时 fail closed。

- **修复**：`render.shadow` 剪影阴影完全失效（游戏 2026-10 更新后）：`LoadShader` 改为签名定位，shader 源码补上引擎要求的尾部 NUL，shader 资产纳入插件包。

- **变更**：引擎 5.1 对齐（以 macOS 客户端为准）：进程级执行错误槽、`LUA ERROR stacktraceback:` 的格式与缩进、`debug.getsize` 契约、C/FF 尾调用与 traceback 命名都与引擎一致；模式/解码/导出任一失败即不发布。

- **修复**：arena GC 通配 `L->base` 崩溃（x64 上保存寄存器落在 Win64 shadow space，被 barrierback prologue 覆盖）。

- **修复**：ANGLE 显式 Vulkan 后端下 DST 的 mediump/lowp shader 被驱动降精度；现在关闭 `enablePrecisionQualifiers`（API 缺失时告警而不是静默回退）。

- **变更**：引擎 `lua_load` 钩子也 dump `luaL_loadbuffer`/`luaL_loadfile` 加载的 chunk 到 `dumped_lua_mods/`（LuaJIT 侧新增 `LJ_DS_LOADLOG`）。

- **新增**：风雪（frostxx/Fengxun）保护壳 mod 的解密/加密脚本与处置流程（离线 CLI 支持 `--selftest` 与 round-trip 验证，产物写独立目录、不动 mod 本体）。

## 3.1.0

- **修复**：陈旧签名库让 `luaL_loadbuffer`/`luaL_loadstring` 的偏移偏低 0x20，所有 mod 报 `unexpected symbol near 'char(N)'`。更新流程现在对失败项清零偏移并重新推断，重复 RVA 守卫只看本轮结果。

- **修复**：`alloc_rpc_channel` 在 `namespace_or_code` 为 nil 时报错。

- **变更**：存在 `Debug.config` 时自动分配控制台。

## 3.0.0

- **变更**：V3 架构——插件统一为 DST mini-mod 包布局，loader 支持包子目录发现与 `package_load`（带 modinfo 沙箱）；`save.fork` 等双面插件全部迁移。

- **新增**：外部插件包：枚举已启用的 DST mod，经 modinfo 信任门加载第三方 LuaJIT 插件包（路径 jail + 包内模块清单），启用前弹确认。

- **新增**：插件配置项烘焙进父 `modinfo.lua`：`configuration_options`、`host_gate`、`AddSection` 分隔，配置读取绑定到属主 modname。

- **变更**：安装布局：壳与核心 Injector 分离（壳进游戏目录，真实 Injector 放 mod `bin64`），共享运行时随 `mod/deps` 分发。

- **变更**：函数定位改为 `.pdata` / `.eh_frame_hdr` 函数起点种子 + soft-match + 图搜索反向种子；740477 客户端/服务端签名 102/102。

- **变更**：ANGLE 改为随包分发 `libGLESv2`/`libEGL` 并在运行时重绑引擎 IAT，不再静态链接。

- **新增**：`render.shadow` 插件上线：太阳驱动的 `GenerateVB` 钩子与 Lua 状态喂入，选项含 `ShadowSunDrive`、`ShadowSilhouetteBatch`、`ShadowLengthBoost`、`ShadowHemisphere`。

- **修复**：LuaJIT `debug.getlocal` 在尾调用层级上崩溃。

- **新增**：debug+ASAN 测试套件与游戏冒烟运行器；发布工作流停用 macOS 构建。

## 2.9.1

- **新增**：存档分支（`save.fork`）补齐 Windows：win32 后端、启动即可用、子进程状态轮询、超时自动结束进程、退出服务器时走 master。

- **变更**：Gen GC 继续打磨：fullgc 校验开销门控（ASAN 构建跳过）、ClearMarks 分块与 arena-slice yield、标记量子排空预算。

- **新增**：`HideGlobalJIT` 选项：全局 `jit` 只对声明 `luajit_compatible` 的模组注入，其余模组环境隐藏（未发布版已移除该选项）。

- **变更**：ANGLE 从主 vcpkg 清单解耦（`tools/angle` + 预构建 `3rd/angle`），CI 缓存重置不再重建 ANGLE。

- **修复**：静态初始化顺序导致的 ASAN SEGV（构造函数早于库名 `std::string` 构造，`loadlib` 收到 nullptr）。

- **修复**：`TheWorld` 周期任务的潜在 nil 引用。

- **修复**：Windows 构建/发布与游戏 VM 相关错误，更新客户端/服务端签名。

## 2.8.0

- **新增**：LuaJIT 分代 GC（分代、帧 GC，禁用 Full GC）。

- **新增**：存档 Fork Save。

- **新增**：顶点缓冲池（VB Pool），带命中率统计（EMA）。

- **变更**：更新 Linux 签名；重命名本地服务器配置目录。

- **修复**：Linux 递归崩溃、lua-debug 模式、`profiler_push` 签名。

## 2.7.3

- **变更**：SlowTailCall 检查器迁移到 C 端。

## 2.7.2

- **修复**：网络模拟器（netsim）的问题。

## 2.7.1

- **修复**：GameLuaModule 相关 bug。

## 2.7.0

- **新增**：客户端渲染顶点缓存、服务器延迟补偿、网络丢包模拟器、压力测试机器人框架、mod 配置选项可视化禁用、modinfo 注入平台环境。

- **修复**：网络优化 bug、读取错误配置文件。
