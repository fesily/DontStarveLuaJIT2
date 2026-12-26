# DST 插件系统

插件包由 `plugin.json` 声明。一个包可提供 Native 入口、Lua 入口或两个入口。`modinfo.lua` 保留 DST 元数据与选项定义。平台是否支持某个插件由 CMake 目标和安装规则决定。只部署当前目标构建的包。

## 启动顺序

1. DST 主函数请求将工作目录切换为 `../data` 时，Injector 在调用原工作目录 API 前读取配置、准备签名服务并同步完成 `EarlyNative`。Native 插件可以在游戏模块初始化前安装必要的 hook。
2. `core.vm` 完成 VM 启动与 Lua 桥接。LuaJIT 和引擎的 PUC Lua 5.1 都可运行插件。`-DDS_PUC_ONLY=ON` 构建只使用引擎 VM。
3. 引擎完成 `ModManager:LoadMods` 后，Lua 加载器从该批次成功加载的 mod 获取入口和环境。内置 Lua 包使用安装 mod 的环境。每个 VM 维护一份 Lua 服务表。

## 包与配置

内置 Native 包部署到 Injector 旁的 `plugins/plugin_<stem>/`，外部 Native 包直接部署到已启用的 DST Mod 根目录。两者均包含 `plugin.json`、`modinfo.lua`、当前平台的动态库和声明的可选 Lua 入口。`native.entry` 使用动态库文件名的 stem。Native 启动前读取客户端当前账户的 modindex 或专服的 modoverrides.lua，外部插件配置与安装器配置隔离。双入口包的 `native.enabled_by` 指向 `modinfo.lua` 中一个布尔选项。Lua 入口读取业务选项，自行决定何时使用功能。

独立 SDK 提供方模块在 `plugin.json` 的 `native.providers` 中声明，并和所属业务插件部署在同一包目录内（内置插件为 `plugins/plugin_<stem>/`，例如 `plugins/plugin_core_vm/sdk_core_vm.dll`；外部插件为 Mod 根目录）。提供方名是不带扩展名的单一路径组件，不允许路径分隔符、`..`、扩展名或等于 `native.entry`，同一数组不得重复。宿主只解析已启用插件声明的提供方，严格校验文件位于包目录内且不是符号链接/重解析点，Windows 下支持从 `.pkg` 孪生文件安全物化。旧版 `Mod/sdk` 目录不再存在，也不会被扫描或作为回退。`dj_backend`/`Jolt` 等插件私有依赖同样放在 `plugins/plugin_physics_jolt/`；`deps/` 只放共享依赖（`lua51*`、frida-gum、第三方共享运行库、Windows 契约桩等）。

构建产物和手工部署是包的交付途径。安装包和 Steam Workshop 仍可使用 `.pkg` 形式分发 Windows 动态库。旧的插件安装、更新目录、版本固定及降级功能已经删除。

## Native 服务与签名

动态库导出 `ds_plugin_sdk_version` 和 `ds_plugin_register_v1`。宿主要求 SDK 版本完全一致。注册回调声明启动函数、接口签名和可选的签名提供者。接口用服务 ID、返回类型和有序参数类型标识。

宿主按硬依赖的服务 ID 排序，拒绝有重复提供者的入口。`get_service` 仅返回声明为依赖且类型匹配的服务。启动成功后服务才可供其他插件使用。标记为 `expose_to_lua` 的服务也进入 Lua 加载器的私有服务表。

签名提供者描述可解析的目标，启动回调负责准备业务状态和安装 hook。需要 hook 的插件先解析所需目标，并拒绝零匹配或多匹配。可安全放弃的准备失败返回 `DS_PLUGIN_FAILED`，硬依赖此插件的入口随之跳过。部分初始化失败返回 `DS_PLUGIN_FAILED_PARTIAL` 并附上失败步骤。宿主记录错误并结束进程。

## Lua 服务

Lua 入口在 DST 完成一轮 `LoadMods` 后启动。每个插件的入口和 `ctx.import` 共用一个函数环境，从 DST 创建的 owner 环境读取 Mod API。插件通过 `ctx` 获取配置、包内脚本和服务。同一 VM 的插件共享桥接表和已发布的服务。

Lua 插件在 `requires` 声明硬依赖，可依赖同一 VM 中其他 mod 的服务。依赖缺失、循环和提供者冲突会阻止相应入口运行。`vm.luajit` 是宿主提供的保留 ID，仅在当前 VM 为 LuaJIT 时可用。`provides` 中的每项服务都必须由入口成功发布后才会对其他插件可见。

每个插件 ID 在同一 VM 中只尝试启动一次。后续 `LoadMods` 批次可启动新增插件，并继续使用此前成功发布的服务。重试失败入口或替换服务提供者需要重建 VM。

包格式与接口示例见 [外部插件指南](external-plugin-guide.md)。
