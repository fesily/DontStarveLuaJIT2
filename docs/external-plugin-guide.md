# 编写 DST 插件

Lua 插件放在正常的 DST mod 下。由 DST 负责选取 mod、应用兼容性规则和创建 mod 环境。把 `plugin.json` 与 `modinfo.lua` 放在同一目录。`modmain.lua` 仍由 DST 加载，建议把服务入口写到独立文件。

```json
{
  "id": "example.labels",
  "lua": {
    "entry": "plugin_main.lua",
    "provides": ["example.labels.format"]
  }
}
```

```lua
local ctx = ...
ctx.services:publish("example.labels.format", function(name)
    return "[" .. name .. "]"
end)
```

其他 Lua 插件可以在自己的 `lua.requires` 声明 `example.labels.format`，再用 `ctx.services:get("example.labels.format")` 取得函数。两侧应约定参数和返回值。接口 ID 在同一插件系统中只有一个提供者。使用 LuaJIT 专属功能的入口可以声明 `vm.luajit`。

`ctx.get_config(key)` 读取 owner 的 mod 配置。`ctx.import("scripts/helper.lua")` 从当前插件包加载源码并传入同一个 `ctx`。相对路径以所在包为基准。入口返回后，声明的服务才统一发布。

## Native 包

将相应平台的模块、清单和选项放入 Injector 的插件目录。Native 加载器从部署目录发现模块。DST 启用列表用于发现 Lua mod 入口。

```json
{
  "id": "example.counter",
  "native": {
    "entry": "plugin_counter",
    "enabled_by": "EnableCounter",
    "provides": [
      { "id": "example.counter.get", "expose_to_lua": true }
    ]
  },
  "lua": {
    "entry": "plugin_main.lua",
    "requires": ["example.counter.get"]
  }
}
```

按 `src/DontStarveInjector/core/PluginSdk.h` 实现 Native 入口。使用 `provide` 登记接口，类型数组第一项填写返回类型，其余项按参数顺序排列。使用 `set_start` 登记启动回调，回调通过 `get_service` 按类型查询硬依赖。`get_bool`、`get_number` 和 `get_string` 读取启动时解析的选项。`EnableCounter` 在 `modinfo.lua` 中定义为布尔配置项。

向 Lua 发布普通 C 函数时，`provide` 还接收一个按真实签名调用函数的适配器。C++ 插件可用 `PluginSdkBindings.hpp` 的 `ds::plugin::sdk::provide` 自动生成。

随目标平台构建和部署包。接口签名或 SDK 版本变更时重新构建调用者与提供者。现有的 `.pkg` 打包工具可用于分发 Windows 模块。
