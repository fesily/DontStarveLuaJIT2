# DST SDK 声明检查与 C++ 生成器

[架构提案](../docs/dst-native-sdk-design.md)的声明与绑定前端。独立构建，不需要游戏、注入器或 LuaJIT。

## 运行时与工具边界

| 目标 | 代码 | 职责 |
| --- | --- | --- |
| `dst_sdk_runtime` | [runtime](runtime/) | 解析规则、读取符号库、注册和调用宿主适配器 |
| `dst_sdk_ir` | [compiler](compiler/) | 解析声明与规则，生成 C++ 头文件；不链接运行时和知识库 |
| `dst_sdk_knowledge`、可选 `dst_sdk_clang` | [dst_knowledge](../tools/dst_knowledge/) | 复用声明模型，离线导入、审查、归档和比较；由 `dst-sdk` CLI 统一调度 |

已有 `DstSdk.hpp`、`DstBindings.hpp` 时，只需要 `sdk/CMakeLists.txt`、`sdk/runtime/`、`sdk/common/`。在使用方工程中：

```cmake
set(DST_SDK_BUILD_TOOLS OFF)
add_subdirectory(sdk)
target_include_directories(my_plugin PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/generated")
target_link_libraries(my_plugin PRIVATE dst_sdk_runtime)
```

将生成头所在目录替换为实际路径。此模式不配置 Broma、Clang 导入器或知识工具。编译器与运行时共享 [BindingTypes.hpp](common/include/BindingTypes.hpp)；符号库与离线工具共用 JSON 读取代码。运行时仍需要 C++20 和 `nlohmann_json`，后者优先使用本地包，未找到时由 CMake 下载固定版本。见[独立消费测试](tests/standalone/CMakeLists.txt)。

## 完整工具构建

默认开启 `DST_SDK_BUILD_TOOLS`，需初始化 `3rd/Broma` 子模块；Broma 首次配置会通过 CPM 获取依赖。安装 Python 3 后，CTest 还会运行符号导出与导入的联测。

从仓库根目录执行（以下为单配置生成器）：

```sh
cmake -S sdk -B builds/sdk -G Ninja
cmake --build builds/sdk
ctest --test-dir builds/sdk --output-on-failure
builds/sdk/dst-sdk sdk/tests/Simulation.bro sdk/tests/Bindings.bro
builds/sdk/dst-sdk --lookup 'Simulation::Update(float)' sdk/tests/Simulation.bro sdk/tests/Bindings.bro
```

输入文件独立解析，按作用域、名称、规范参数、变参和成员 `const` 合并。用报告里的完整键查询重载；不含参数的名称只有在唯一时才可用。将 `sdk/tests/Conflict.bro` 加入上述输入可查看冲突的来源位置。未绑定是合法状态，解析失败、查询歧义或任意声明冲突返回非零。

## 独立绑定文件

```sh
builds/sdk/dst-sdk sdk/tests/Simulation.bro --bind win sdk/tests/Simulation.win.bro
```

`--bind 平台 文件` 可以重复。平台为 `win`、`linux`、`imac`、`m1`、`ios`、`android32` 或 `android64`。文件只放规则，普通声明仍由原版 Broma 解析。规则须指定完整参数列表和成员 `const`。同一函数同一平台只能有一条规则，不能覆盖原声明中的显式地址或 inline 标记。

```cpp
bind Simulation::Update(float) = sig("48 89 5C 24 ?? 57").offset(-0x3E).where(VerifyUpdate);
bind Simulation::IsPaused() const = resolve(sim::FindPaused);
bind Simulation::Inspect(const Entity*) = sig("E8 ?? ?? ?? ??").map(FindEntry);
```

`sig` 接受空格分隔的两位十六进制字节或 `??`；`resolve` 指定无需特征码的候选提供者。后续步骤按顺序保存：`offset` 是有符号 32 位十进制或十六进制偏移，`map` 转换候选，`where` 筛选候选。回调为带可选命名空间的名字，不支持内嵌 C++。

`[unbound]` 表示没有任何显式偏移、inline 标记或实现规则。存在规则不等于已找到函数。命令行默认检查语法、目标声明及冲突，不链接或执行回调，也不读取游戏进程。

`BindingRule::implementation` 区分 `Locator`（包含 `origin` 和 `steps`）与 `CustomImplementation`。升级旧版运行时后需重新生成 `DstBindings.hpp`。原有 `sig` 和 `resolve` 语法不变。

`build_model` 接受多个前端提交的 `Declaration`，保留原始来源，并以规范拼写索引类型。首版只处理 Broma 的常用类型子集，模板内容不做语义解析，未解析类型名不推断布局。暂不处理别名、继承、平台字段范围、padding、属性或独立内联代码块。查询键不依赖声明顺序，但不等于能跨重命名的持久 ID。

## 生成 C++20 头文件

```sh
builds/sdk/dst-sdk --emit-cpp builds/sdk/demo sdk/tests/Simulation.bro --bind win sdk/tests/Simulation.win.bro
```

`--emit-cpp` 对整个模型生成三个头文件，不能和 `--lookup` 同用。声明冲突会阻止生成。每个目标请选择独立输出目录；重新生成会覆盖生成器标记的同名文件。

- `DstSdk.hpp` 仅依赖标准库，声明 `dst` 命名空间下的类、普通方法、静态方法和自由函数。简单的未知指针或引用类型会自动前置声明。未验证的游戏对象按值传递、模板和带命名空间的自定义类型暂不支持。
- `DstImports.hpp` 是给加载器使用的契约目录，`dst::sdk::generated::imports` 包含规范键与公开链接名，不依赖运行时。目录列出全部函数声明，不代表每个函数都有实现或被插件引用。
- `DstBindings.hpp` 引用同目录的 `DstSdk.hpp` 和 [BindingRuntime.hpp](runtime/BindingRuntime.hpp)，通过 `dst::sdk::generated::symbols()` 按规范键查询签名、原版 Broma 数字绑定和各平台的 `BindingRule`。规则保留文件名和行号，不嵌入本机目录。使用生成物只需链接 `dst_sdk_runtime`，解析 `.bro` 才需要 `dst_sdk_ir`。

```cpp
#include "DstSdk.hpp"
#include "DstBindings.hpp"
#include "Resolution.hpp"

auto locate_update(dst::sdk::Image bytes, const dst::sdk::Callbacks& callbacks) {
    const auto& entry = dst::sdk::generated::symbols().at("Simulation::Update(float)");
    return dst::sdk::resolve(entry.rules.at("win"), bytes, callbacks);
}
```

这里只生成声明，不提供可链接的方法定义或转发桩。类是不可构造、复制或销毁的接口视图；不能用 `sizeof` 推断实际布局。字段、构造与析构原型及虚函数标记仅保存在元数据中，不生成对象存储、继承关系、虚表或 inline 函数体。参见 [编译与运行测试](tests/GeneratedConsumer.cpp)。

## 实验性直接导入

插件和提供库使用同一目标 ABI 和同一份 `DstSdk.hpp`。插件链接提供库，无需链接 `dst_sdk_runtime` 或包含 `DstBindings.hpp`。

```cpp
#include "DstSdk.hpp"

int tick() {
    dst::Simulation::Inspect(nullptr);
    return dst::Add(10, 31);
}
```

### 原生 C++ 修饰名

配置 `DST_SDK_CLANG_ROOT` 后，为每个目标生成独立目录：

```sh
dst-sdk --emit-cpp out/win --target x86_64-pc-windows-msvc sdk/tests/Simulation.bro sdk/tests/Codegen.bro
dst-sdk --emit-cpp out/linux --target x86_64-unknown-linux-gnu sdk/tests/Simulation.bro sdk/tests/Codegen.bro
dst-sdk --emit-cpp out/mac --target x86_64-apple-darwin sdk/tests/Simulation.bro sdk/tests/Codegen.bro
```

`--target` 不选择定位规则，仍通过 `--bind` 指定。生成头使用 `namespace dst { inline namespace sdk_v1 { ... } }`，不需要汇编标签或导入宏。提供库定义自由函数时用 `int dst::Add(...)` 等限定名，避免在外层 `namespace dst` 中声明另一个函数。`sdk_v1` 表示 SDK ABI 版本，不随游戏版本变动；破坏兼容性的声明变更需要显式升级版本。

[ClangTarget](compiler/ClangTarget.cpp) 按生成头中函数名的字节位置查询 libclang 的声明和修饰名。`DstImports.hpp` 记录 `target_triple` 和规范键映射，`DstBindings.hpp` 使用同一组名字。依赖标准库的声明需要 libclang 能找到目标头文件，无法解析时停止生成。相同名字不能证明调用约定、标准库 ABI 或对象布局兼容；目标三元组是生成记录，不是运行时兼容性检查。

LLVM 安装包含 `llvm-nm` 时，`sdk-native-*` 将 [NativeProbe](tests/NativeProbe.cpp) 交叉编译为 Windows COFF 和 Linux ELF 目标文件，比对九个未定义符号。该测试不运行 Windows/Linux 插件，也不代表已用 `cl.exe` 验证。

### Windows x64 导入库

上面的 `--target x86_64-pc-windows-msvc` 还会从同一批修饰名生成 `DstSDK.def`。用 `llvm-dlltool` 打包，无需先构建提供库：

```sh
cmake -DINPUT=out/win -DPREFIX=out/DstSDK -P sdk/cmake/PackageWindows.cmake
```

工具不在 PATH 时追加 `-DDLLTOOL=/path/to/llvm-dlltool`（放在 `-P` 之前）。将生成的 `out/DstSDK` 加入插件工程的 `CMAKE_PREFIX_PATH`：

```cmake
find_package(DstSDK CONFIG REQUIRED)
target_link_libraries(MyPlugin PRIVATE DstSDK::SDK)
```

分发目录包含 `include/DstSdk.hpp`、`lib/windows-x64/DstSDK.lib`、完整契约 `DstSDK.def` 及 `cmake/` 下的包配置和模块构建脚本。普通插件只需链接 `DstSDK::SDK`，不需要 `llvm-nm`。链接器可生成标准导入跳板，不需要 SDK 手写转发函数。`.lib` 仅供链接，**不会提供运行时实现**。按正常 Windows 加载流程，仍需有导出对应名字的 `DstSDK.dll`。

Ninja 和 LLVM 工具齐全时，`sdk-windows-package` 使用 `clang-cl`、`lld-link` 构建两个独立 PE 测试插件，`llvm-readobj` 检查提供库名和按需导入的 3 / 9 个名字。启用 Gum 时再用 `dst-sdk-pe-reader` 核对名字；若 Gum 与 libclang 宿主架构不同，可在编译器构建中指定 `-DDST_SDK_PE_READER=/path/to/dst-sdk-pe-reader`。该测试不执行 PE 文件。

### Windows 虚拟模块契约

`DstSDK.dll` 是导入表中的逻辑名称。实现模块可以像插件一样消费契约，同时导出自己的实现。用已分发的开发包即可构建，无需生成目录：

```cmake
find_package(DstSDK CONFIG REQUIRED)
dst_sdk_windows_module(dst-sdk-core Core.cpp)
```

此命令使用 `llvm-nm` 从 `dst-sdk-core_objects` 的实际定义中提取与契约匹配的导出，并将 `dst-sdk-core` 链接到完整导入库。物理文件名应与 `DstSDK.dll` 区分。模块内部已满足的引用不是外部依赖。不要用模块生成的部分导入库链接其他 SDK 消费者。

宿主使用同一个 Gum 接口检查插件和候选提供库。`inspect_windows_module` 要求 AMD64，保留 `DstSDK.dll` 的全部具名导入，拒绝序号导入和来自其他 DLL 的 SDK 名字。`exports` 只包含识别为 SDK 名字的常规非零导出，排除转发导出。宿主先决定哪些模块有权提供实现，再显式注册：

```cpp
using namespace dst::sdk;
auto plugin = inspect_windows_module(plugin_path);
auto core = inspect_windows_module(core_path);
Providers providers;
providers.native = check_native;
providers.compiled["core"] = {std::move(core.exports), check_core, std::move(core.imports)};
std::vector<std::string_view> names(plugin.imports.begin(), plugin.imports.end());
auto plan = plan_providers(generated::symbols(), names, "win", image, providers, callbacks);
```

`sdk-windows-package` 另构建 `virtual_plugin.dll` 和 `dst-sdk-core.dll`。两者都从 `DstSDK.dll` 导入，前者要求 `LocalOnly()`，后者实现 `LocalOnly()` 并要求 `Add(int,int)`。配置 Gum 读取器后，用实际 PE 符号和模拟的原生绑定、审核结果验证依赖闭包。此路径只完成构建与离线规划，尚无虚拟模块加载器；`ready()` 不能让系统加载器自动重定向导入。

### Windows 实体提供库

宿主工程可用生成目录（含 `DstSDK.def`）和原生 C++ 定义单独构建 `DstSDK.dll`，不链接插件用的导入库：

```cmake
include("${repo}/sdk/cmake/WindowsProvider.cmake")
dst_sdk_windows_provider(provider "${generated}" "${repo}/sdk/tests/ImportProvider.cpp")
```

提供库用 `llvm-nm` 获取对象文件实际定义的外部名字，与完整契约取交集生成专用导出表。实现直接包含 `DstSdk.hpp`，无需手写修饰名或转发函数。插件仍链接独立分发的完整 `.lib`，不能用提供库构建时产生的部分 `.lib` 替换它。此路径仅适用于编译进提供库的实现，不会把运行时解析的地址变成 DLL 导出。

启用 Gum 后，宿主可在加载前调用 `inspect_windows_contract(plugin, provider)`。它要求两个 PE 都是 AMD64，按文件名检查 `DstSDK.dll`，拒绝该库的序号导入以及从其他 DLL 导入的 SDK 名字。`imports` 保留该库的全部具名导入，`missing_exports` 列出没有常规非零导出的名字（包括转发导出）。缺失时应停止加载；通过时仍应把全部 `imports` 交给 `plan_imports` 检查契约和宿主策略。文件名和导出覆盖不证明 DLL 可信、ABI 兼容或实际加载路径正确。

测试提供库仅实现 `Add`、`HasSimulation` 和 `Inspect`。Gum 测试分别验证三个导入全部满足、九个导入缺六个，以及同名函数来自 `Other.dll` 被拒绝。

### 兼容模式

不传 `--target` 时保留原实验方案。模拟提供库和插件都定义 `DST_SDK_DIRECT_IMPORTS` 才会使用元数据中的显式名字；不定义时普通 C++ 链接名与该目录不匹配。编码为 `dst_sdk_v1_` + `f_`（自由函数）、`s_`（静态方法）或 `m_`（实例方法）+ 十六进制编码的 `规范键 + NUL + 返回类型`。Mach-O 符号表另有前导 `_`。

`sdk-direct-imports` 用 `nm` 核对[插件](tests/ImportPlugin.cpp)实际引用的子集，并由[宿主](tests/ImportHost.cpp)以 `RTLD_NOW` 加载插件，检查[模拟库](tests/ImportProvider.cpp)导出并运行两次。实例方法只验证链接，不伪造游戏对象。系统链接器仍可生成平台符号桩，没有 SDK 通用转发层。

当前试验使用 Clang/GCC 的显式汇编符号名，测试目标面向 macOS 和 Linux。尚未生成 Windows 导入库，也未把定位结果或 `bind_custom` 注册表接入系统动态链接器。以下运行时 API 是独立的验证路径。

## 可选的 Frida Gum 导入读取器

`dst_sdk_gum_imports` 使用 Gum 的文件 API，在加载之前读取 SDK 名字，不执行插件初始化代码。仅加载器链接这个组件。已有 `Frida::Gum` 时直接复用，否则通过 `DST_SDK_GUM_ROOT` 指向与宿主架构匹配的 `include/`、`lib/` 目录。例如使用本仓库的 macOS x86_64 共享库：

```sh
cmake -S sdk -B builds/sdk-gum -G Ninja -DCMAKE_OSX_ARCHITECTURES=x86_64 \
    -DDST_SDK_GUM_IMPORTS=ON -DDST_SDK_GUM_ROOT="$PWD/3rd/frida-gum/osx"
cmake --build builds/sdk-gum
ctest --test-dir builds/sdk-gum -R 'sdk-(gum-imports|direct-imports)' --output-on-failure
```

宿主管理 Gum 初始化和释放。已初始化 Gum 的宿主无需重复初始化。`sdk-gum-imports` 不调用 `nm`，`sdk-direct-imports` 另用 `nm` 交叉核对。以下代码放在宿主加载前的检查阶段：

```cpp
#include "DstBindings.hpp"
#include "GumImports.hpp"

auto inspect(const std::filesystem::path& plugin, dst::sdk::PluginFormat format,
             const std::string& platform, dst::sdk::Image image,
             const dst::sdk::Callbacks& callbacks, const dst::sdk::CheckProvider& check) {
    const auto names = dst::sdk::read_sdk_imports(plugin, format);
    const std::vector<std::string_view> views(names.begin(), names.end());
    return dst::sdk::plan_imports(dst::sdk::generated::symbols(), views,
                                  platform, image, callbacks, std::nullopt, check);
}
```

- `MachO` 选取宿主 CPU 切片，从符号表提取未定义外部名字并去掉一个 `_`。不依赖已解析的 chained fixup 地址。
- `Elf` 读取未定义动态符号，包括 `NOTYPE`。Mach-O 和 ELF 要求有可读的符号表；不支持仅凭重定位数据恢复被裁剪的符号。
- 通用 `Pe` 读取具名导入，跳过按序号导入，不检查提供库。Windows x64 提供库预检使用上面的 `inspect_windows_contract`。

读取器保留 `dst_sdk_v` 前缀和当前生成器使用的 `dst::sdk_v数字` 命名空间（Itanium、Microsoft 修饰名），排序去重，不丢弃未知版本。只识别命名空间，不反解签名。文件读取错误应中止预检，不要将异常当作空依赖。导入名字不证明提供方身份或 ABI 兼容性。

## 按需绑定计划

加载器使用新版 `DstBindings.hpp` 中的 `BindingEntry::link_name`，升级后请重新生成头文件。平台层只传入 SDK 导入名（Mach-O 去掉一个前导 `_`），保留未知版本，不能先与已知契约取交集。

```cpp
#include "DstBindings.hpp"

dst::sdk::BindingPlan preflight(std::span<const std::string_view> names,
                                const std::string& platform, dst::sdk::Image image,
                                const dst::sdk::Callbacks& callbacks,
                                const dst::sdk::CheckProvider& check) {
    return dst::sdk::plan_imports(dst::sdk::generated::symbols(), names,
                                  platform, image, callbacks, std::nullopt, check);
}
```

- 每次计划索引完整声明表，按链接名去重。未知名记录在 `unknown_imports`，整批停止，不读符号库或调用回调。空导入集无需绑定。
- `required` 以规范键索引，只解析实际导入的函数。仅当所需函数没有当前平台显式规则或偏移时才读取可选数据库；裸名消歧仍考虑所有重载。
- `Located` 和 `AwaitingCustom` 可交给宿主的 `CheckProvider` 审核。宿主根据当前平台、构建和提供方判断 `Missing`、`Incompatible` 或 `Verified`。不提供检查时为 `Unverified`；解析失败保留原始诊断，不能被审核回调覆盖。
- `ready()` 要求没有未知导入且全部依赖经宿主确认。它只表示计划通过审核，不执行绑定或加载。示例测试将真实插件导入名用于合成 `win` 数据的计划检查，另行用本机系统链接器验证模拟库，不代表游戏 ABI 已验证。

### 多来源实现选择

`plan_providers()` 复用 `plan_imports()` 的导入预检和定位逻辑。单个 Native 来源使用现有定位规则、符号库和宿主审核；多个 Compiled 来源按提供方 ID 和实际导出名集合声明。策略按规范键设置，无需在 `.bro` 中重复登记每个 C++ 定义。`custom()` 仍限定为编译实现。

```cpp
using namespace dst::sdk;
Providers providers;
providers.native = check_native; // CheckProvider
providers.compiled["sdk"] = {std::move(contract.exports), check_compiled};
providers.policies["Simulation::IsPaused() const"] = BindingPolicy::PreferNative;
std::vector<std::string_view> names(contract.imports.begin(), contract.imports.end());
auto plan = plan_providers(generated::symbols(), names, "win", image, providers, callbacks);
```

此例的 `contract` 来自 `inspect_windows_contract()`。`check_compiled(key, entry)` 由宿主针对该提供库审核 ABI，返回 `ProviderCheck`。导出名只用于发现，未审核的候选不会通过。普通 Windows DLL 加载仍需独立检查 `missing_exports`；选择 Native 不会自动补齐 DLL 导出。

| 策略 | 行为 |
|---|---|
| `Unique`（默认） | 只接受唯一通过审核的候选 |
| `NativeOnly` | 不查询编译实现，与 `custom()` 冲突 |
| `CompiledOnly` | 不扫描原生镜像、不读取符号库 |
| `PreferNative` / `PreferCompiled` | 优先指定来源，同一优先级的多个有效实现仍冲突 |

原生无匹配或审核返回 `Missing` 时允许选择另一来源。定位歧义、回调错误、候选被过滤、未审核或不兼容都会阻止选择，偏好不能覆盖错误。`required[key].candidates` 保留发现的实现及审核结果，`selected` 仅在成功时包含来源和提供方 ID。`state` 保留原生定位或 `custom()` 状态，不能据此推断最终选择。旧 `plan_imports()` 只计划直接导入，保持单审核接口，不填充 `selected`。

### 提供库依赖

`CompiledProvider::imports` 是该模块实际向外部请求的 SDK 链接名，不是插件的导入表，也不是每个函数的调用列表。同一模块内部已链接的调用无需登记。宿主应在规划前填入完整导入集，空集表示没有依赖，不表示检查失败。例如使用 Gum：

```cpp
const auto names = read_sdk_imports(provider_path, format);
providers.compiled.at("sdk").imports.insert(names.begin(), names.end());
```

`plan_providers()` 从插件的 `direct` 规范键开始，只展开被选中的编译模块。一个模块只展开一次，一个规范键只规划一次，传递依赖沿用相同的策略和审核。`required` 包含直接和间接需求；`module_imports[id]` 记录模块需要的规范键，可通过 `required[key].selected` 继续追踪。未选中的候选不引入依赖。选中后若依赖失败，计划不会自动改选另一实现。

未知插件导入在规划开始前拒绝；未知模块导入在展开时记录到 `unknown_dependencies[id]`，此前可能已经执行审核。`cycle` 记录首条闭合的模块 ID 路径，例如 `controller -> simulation -> controller`。未知导入、循环或任何未通过审核的需求都会使 `ready()` 返回 `false`。

`sdk-gum-dependencies` 从两个测试动态库中读取导入，验证 `LocalOnly()` 间接要求 `Add(int,int)`，并通过系统链接器实际调用。规划器本身不加载模块、不转换地址，也不解决 Windows 上 `DstSDK.dll` 自身如何获得原生实现的问题。

### 从绑定选择到链接计划

`BindingPlan` 按规范键选择实现；[LinkPlan](runtime/LinkPlan.hpp) 按消费模块列出具体的导入关系。使用 `plan_providers()` 的结果：

```cpp
#include "LinkPlan.hpp"

if (plan.ready()) {
    auto links = dst::sdk::make_link_plan(plan, "my-plugin");
    // links.modules.back() is the root plugin.
}
```

`modules` 按符号依赖顺序排列，被选中的编译模块各出现一次，即使它没有导入；根插件始终在最后。每个 `ModuleLinks::imports` 以规范化后的链接名索引，`LinkEdge::key` 记录规范键。多个模块引用同一函数时，各自保留链接关系，不重复定位或审核。`target` 取决于最终选择：

- `ExportTarget::module_id` 指向前面出现的模块，导出名与导入名相同。
- `NativeTarget::image_offset` 是相对定位输入镜像的位置，零有效，不是函数指针。宿主仍需确保所用镜像及其地址映射正确。

例如 Windows 测试的顺序为 `core`、`virtual_plugin`。`core` 的 `Add` 指向模拟镜像位置 0，`virtual_plugin` 的 `LocalOnly` 指向 `core` 的同名导出。计划独立持有这些数据，不依赖原始 `BindingPlan` 的生命周期。

根插件 ID 必须非空，不能与 `native` 或已选提供库重名。未就绪、缺少实现选择（包括有导入的旧 `plan_imports()` 结果）或依赖顺序不完整时，转换抛出 `std::invalid_argument`。此阶段不加载模块、不执行链接或初始化；符号依赖顺序不表示生命周期约束。

### 多根模块集合

宿主将进程内本次启用的根模块一起提交给 `plan_modules()`。`plugins` 保存普通根插件的实际 SDK 导入名；已授权的编译模块如需主动启动，只在 `active_providers` 中列出 ID，复用 `providers.compiled` 里的导入，不重复声明。

```cpp
ModuleSet modules;
modules.plugins["client"] = client_symbols.imports;
modules.plugins["overlay"] = overlay_symbols.imports;
modules.active_providers.insert("core");
auto batch = plan_modules(generated::symbols(), modules, "win", image, providers, callbacks);
if (batch.ready()) {
    auto links = make_link_plan(batch);
}
```

至少需要一个根。普通根 ID 不得与任何已注册编译模块重名；主动提供库必须已注册。任一根导入未知名字，整批在定位和审核前停止，`unknown_dependencies[id]` 保留来源。`direct` 为根需求并集，`module_imports` 保留各模块自己的需求。每个规范键共用一次选择，未选中且未主动启动的模块不参与。独立规划之间没有进程全局状态。

`LinkPlan::roots` 标识全部根，不能根据 `modules.back()` 推断。即使根没有导入也会保留；同时作为根和依赖的提供库只出现一次。将整份计划交给一个 `ModuleLifecycle` 实例激活，避免为不同插件重复启动共享模块。

### 宿主模块生命周期

[ModuleLifecycle](../src/DontStarveInjector/core/ModuleLifecycle.hpp) 在宿主侧消费一份 `LinkPlan`。普通插件和编译提供库使用同一套操作。调用方先筛选启用的模块，再按模块 ID 提供现有的 `PluginManifest`；无服务需求的模块可使用空清单。只考虑计划中的模块，外部已发布的服务由 `available_services` 指明。缺少清单、服务缺失、重复提供或服务依赖成环会在任何加载操作之前拒绝整批计划。

1. 按链接计划逐个 `load`，整批完成后再逐个 `link`。
2. 所有链接成功后，按 `PluginServiceGraph` 计算的服务顺序逐个 `register_module` 和 `start`。宿主负责在 `start` 成功返回之前发布声明的服务。符号已链接不代表提供模块已启动，依赖启动副作用时需显式声明服务依赖。
3. 操作失败时由宿主回调抛出异常。`activate()` 返回 `false`，`failure()` 给出模块、尝试进入的阶段和错误，`phase(id)` 保留最后完成的阶段。每个实例只允许单线程执行一次；不回滚已发布的服务，不自动卸载句柄。

`sdk-module-lifecycle` 用模拟宿主操作验证阶段顺序和失败行为。该组件不进入 `dst_sdk_runtime`，尚未替换注入器现有的 `DynamicPluginLoader` 或 `PluginHost`，也不管理操作系统在加载期间执行的初始化代码。

## 初始化与调用

`BindingRuntime` 构造时按平台解析并缓存每个函数的结果，包括失败原因。不会保存输入字节区间或定位回调。每个实例只用于一次构建和一套规则；切换平台、镜像或回调时创建新实例。无进程全局缓存或磁盘缓存。

以下使用 [Codegen.bro](tests/Codegen.bro) 中的 `Add`，可直接使用测试构建生成的 `builds/sdk/generated/DstBindings.hpp`：

```cpp
#include "DstBindings.hpp"

int add(int a, int b) { return a + b; }

int main() {
    using namespace dst::sdk;
    const std::uint8_t bytes[]{0};
    BindingRuntime runtime(generated::symbols(), "win", bytes);
    runtime.bind<"Add(int,int)">(0, add);
    return runtime.invoke<"Add(int,int)">(10, 32) == 42 ? 0 : 1;
}
```

`find(key)` 对未知符号返回空指针。`Unbound` 表示没有绑定，`NotApplicable` 表示只有其他平台绑定，`Unsupported` 表示非普通函数或 inline 标记，`Failed` 可通过 `resolution` 查看具体错误。`Located` 只说明规则得到唯一位置或固定偏移在区间内，不证明 ABI。`bind` 要求显式提供预期位置和签名匹配的非空宿主函数，成功后才进入 `Callable`。`invoke` 不会执行区间中的字节，也不会隐式调用游戏原生函数。

生成器为普通函数生成 `Adapter<"规范键">::Pointer`，实例方法以 `T*` 或 `const T*` 作为首参，静态方法不额外传参。变参和 Broma `callback` 方法没有自动调用适配器。注册应在单线程初始化期完成，之后可并发只读查询；宿主函数的生命周期和线程安全由调用者管理。完整示例见 [RuntimeTest.cpp](tests/RuntimeTest.cpp)。

### 不需要地址的实现

当某个方法由宿主直接实现时，在对应平台的规则文件中声明 `custom()`，例如 [Codegen.win.bro](tests/Codegen.win.bro)：

```cpp
bind Controller::HasSimulation() const = custom();
```

`resolve(F)` 要求 `F` 返回候选位置；`custom()` 使用函数自身的规范键注册实现，不接受定位步骤。只有能生成类型适配器的普通函数才支持 `custom()`。

```cpp
using namespace dst::sdk;
bool has_simulation(const dst::Controller* self); // 宿主提供定义

bool query(const dst::Controller* controller) {
    BindingRuntime runtime(generated::symbols(), "win", {});
    runtime.bind_custom<"Controller::HasSimulation() const">(has_simulation);
    return runtime.invoke<"Controller::HasSimulation() const">(controller);
}
```

此例用空镜像演示独立调用。实际使用时可在初始化期间注册一次并复用实例。状态从 `AwaitingCustom` 变为 `Callable`，始终没有 `resolution` 或 `target()`。符号库不会覆盖当前平台的显式实现。`bind_custom` 不能替代失败、歧义或缺失的原生绑定；直接对 `custom()` 调用 `resolve` 返回 `NoLocator`。

## 用外部符号数据库补全声明

无需修改 `.bro` 或重新生成头文件。使用 [export_symbols.py](../tools/symmatch/export_symbols.py) 将 Ghidra 的名字表导出为带平台信息的 JSON。下面是可从仓库根目录运行的合成示例；`Simulation.bro` 在此仅作为计算测试摘要的文件，并非实际模块。

```sh
python3 tools/symmatch/export_symbols.py --platform win --base 0x1000 \
    --names sdk/tests/Names.tsv --module sdk/tests/Simulation.bro --out builds/sdk/demo
```

实际使用时 `--base` 必须和分析时的镜像基址一致，`--module` 指向对应的原始二进制。旧导出不带平台时需用 `--platform` 重新导出。省略该选项不会改变旧导出格式。

```cpp
#include "DstBindings.hpp"

dst::sdk::BindingRuntime initialize(dst::sdk::Image mapped_image,
                                    const std::string& measured_sha256,
                                    const dst::sdk::Callbacks& callbacks) {
    using namespace dst::sdk;
    DatabaseInput db{"builds/sdk/demo/Simulation.bro.symbols.json", measured_sha256};
    return BindingRuntime(generated::symbols(), "win", mapped_image, callbacks, db);
}
```

- `measured_sha256` 由宿主独立计算，必须是原始模块文件的 64 位小写十六进制 SHA-256 字符串。不能直接回填 JSON 内的摘要。运行时比较身份，不自行从内存计算文件摘要，也不验证数据库签名。只加载可信来源的数据库。
- `ranges` 每行为 `[起始 RVA, 结束 RVA（不含）, 名称]`，均相对 `mapped_image[0]`。传入完整的 RVA 布局镜像，不是磁盘文件字节或单独的 `.text`。平台或摘要不匹配、JSON 格式错误会在执行任何定位回调前抛出异常。
- 默认要求完整规范键，如 `Simulation::Update(double)`。若导出仅有 `Controller::GetSimulation` 这类限定名，可显式设置 `db.allow_unique_names = true`。仅在整个 SDK 内该名称对应一个函数时尝试匹配，不能证明游戏本身不存在其他重载。不会自动解码 ABI 名字。
- 只补全当前平台缺少显式绑定的函数，不新增公开符号，不覆盖 `inline`、固定位置或失败的定位规则。重复位置去重，多个不同位置报告 `Ambiguous`，越界报告 `OutOfRange`。`find(key)->database_source` 记录来源路径。成功仅进入 `Located`，不会自动获得调用权限。

完整用例见 [DatabaseTest.cpp](tests/DatabaseTest.cpp)。

## 离线知识与证据审查

接上面的导出示例：

```sh
builds/sdk/dst-sdk --knowledge builds/sdk/demo/Simulation.bro.symbols.json sdk/tests/Simulation.bro
```

可重复 `--knowledge 文件`，也可省略 `.bro` 单独查看数据库。每个 `(platform, module_sha256)` 独立报告。合成示例输出 `unique=2/4 unmatched=3 conflicts=0`：四个公开普通函数中两个有唯一入口候选，另有三个名称没有精确匹配。这里不统计显式绑定或规则的解析结果。不同开始 RVA 视为入口歧义，保留所有来源并返回非零；相同入口的不同结束位置不会引起入口冲突。未匹配名称也参与歧义检查，裸名可能代表多个重载。

[Knowledge.hpp](../tools/dst_knowledge/Knowledge.hpp) 属于 `dst_sdk_knowledge`。`import_symbols(knowledge, path, revision)` 保留原名、区间、模块名、来源路径、可选修订号和从零开始的行索引，按 `image_base + RVA` 查找导出器的 `provenance`。相同证据重复导入幂等。离线读取只检查摘要格式，不独立确认模块身份。

`review_entries(model, knowledge.at(scope), aliases)` 只生成审查视图，默认精确匹配。可通过 `aliases` 显式映射已审查的原名到公开函数键，不会改写 `.bro`、生成物或运行时绑定。导入状态一律是 `Observed`，即使带有工具标签也不例外。`verified_entry()` 要求公开函数有唯一未驳回的入口且存在 `Verified` 证据；`Rejected` 仍保留在报告数据中。当前验证状态和推导引用仅为 C++ 数据，尚无持久化审查记录或自动失效传播。入口证据不能证明原型、布局或 ABI。参见 [KnowledgeTest.cpp](tests/KnowledgeTest.cpp)。

## 类型知识审查

```sh
builds/sdk/dst-sdk --types sdk/tests/Simulation.bro sdk/tests/Bindings.bro
builds/sdk/dst-sdk --types sdk/tests/Simulation.bro sdk/tests/Conflict.bro
```

`--types` 只比较 `.bro` 声明里的字段类型、返回类型和各参数类型，不检查绑定。第二条命令预期返回非零：`Simulation::Update(float)` 的返回值有 `void` 和 `int` 两种说法，参数仍一致。不同参数列表默认是不同重载；外部来源只有在确认同一身份后才能通过 `add` 向同一个参数槽提交不同类型。

`parse_type` 处理 Broma 类型子集。`Type::layers` 取代原 `indirection` 字符串，按从内到外的顺序记录指针、常量指针、左值和右值引用；`spelling()` 输出规范拼写。按值参数去掉顶层 `const`，字段数组长度来自声明的 `array_count`。模板仍按名称处理，不解析任意 C++ 声明。

```cpp
using namespace dst::sdk;
TypeKnowledge types;
types.observe(import_broma("sdk/tests/Simulation.bro"));
BuildScope build{"win", measured_sha256};
Evidence source{{"layout.tsv", "r1", 7}, "demo", "fixture", {}};
TypeSubject field{"Simulation::mCount", TypeProperty::FieldOffset};
types.add(field, {std::uint64_t{0}, "0", source, build});
auto report = types.review(build);
```

`review()` 仅审查公共断言，`review(build)` 再纳入该平台和模块摘要下的断言。大小、对齐与字段偏移以字节计，必须指定构建。示例中的零是有效的观测值，并非实际游戏偏移。未知值使用 `std::monostate`，保留证据但不参与候选比较。只有唯一且有验证证据的候选才由 `verified_value()` 返回。布局数据不会改变生成的 C++ 类或运行时。

参见 [TypeKnowledge.hpp](../tools/dst_knowledge/TypeKnowledge.hpp) 和 [测试](tests/TypeKnowledgeTest.cpp)。

## 可选的 Android ARM64 头文件导入器

`DST_SDK_CLANG_ROOT` 指向同一套 LLVM 的安装前缀，需包含 `bin/clang`、`include/clang-c/Index.h`、`lib/libclang` 和 Clang 内置头文件。默认不启用，运行时不依赖 LLVM。以下使用本机 Homebrew LLVM 16：

```sh
cmake -S sdk -B builds/sdk-clang -G Ninja -DDST_SDK_CLANG_ROOT=/opt/homebrew/opt/llvm@16
cmake --build builds/sdk-clang
builds/sdk-clang/dst-sdk --types --clang-android64 sdk/tests/Simulation.hpp sdk/tests/Simulation.bro
builds/sdk-clang/dst-sdk --types --clang-android64 3rd/dst/game_decompiler/types_android_2.3.1.hpp
```

`--clang-android64` 可重复，仅用于 `--types`，同次输入应属于同一目标版本。以 `aarch64-linux-android21`、C++17 freestanding 解析，禁用宿主系统头文件，保留 LLVM 内置头文件和相对引用。只收集主文件声明，跳过函数体；解析出现错误即终止。此配置不是完整 NDK 工程环境。

`records` 统计不同类和结构体名称（含前置声明），`declarations` 统计导入的字段和函数等声明。`skipped` 是显式跳过的节点数，具体位置输出至标准错误，例如类模板、位域、函数指针签名；不统计未遍历子树或忽略的枚举、别名等节点。`__ret` 和 `auto` 返回值保留原文并记作未知。`unique` 统计有唯一已知候选的字段、返回值和参数属性占全部已收录属性的比例，`shared` 是其中 Clang 和 Broma 均提供相同已知值的数量。冲突返回非零。这里不比较基类或虚表，也不验证布局、ABI 或游戏二进制。

链接 `dst_sdk_clang` 后可通过 [import_android_header](../tools/dst_knowledge/ClangImport.hpp) 取得 `ClangUnit`。`records` 保存直接基类名称，`declarations` 保留静态、虚方法及成员 `const` 等信息。跨构建使用 `unit.observe(types, BuildScope{"android64", measured_sha256}, revision)` 限定证据范围；省略作用域会把类型声明作为公共观测，仅适合单目标审查。不会自动生成公开接口。参见 [ClangTest.cpp](tests/ClangTest.cpp)。

## Android ARM64 对象布局

额外启用 `DST_SDK_LAYOUT` 需要同一 LLVM 安装前缀里的 Clang C++ 开发头文件、`clang-cpp` 和 `LLVM` 动态库。此功能默认关闭，运行时无新增依赖。以下命令按完整限定名查询单个类，不需要游戏二进制：

```sh
cmake -S sdk -B builds/sdk-clang -G Ninja \
    -DDST_SDK_CLANG_ROOT=/opt/homebrew/opt/llvm@16 -DDST_SDK_LAYOUT=ON
cmake --build builds/sdk-clang
builds/sdk-clang/dst-sdk --layout cSimulation --clang-android64 \
    3rd/dst/game_decompiler/types_android_2.3.1.hpp
```

`--layout` 从 Clang 的 `ASTRecordLayout` 读取完整对象的大小、对齐、直接基类和直接具名字段，以十六进制字节显示。`virtual-base` 仅指查询类型作为最派生完整对象时的直接虚基类，不能在其他派生类中复用。具名位域的字节偏移标为 `?`，零偏移显示为 `+0x0`。跳过匿名字段、联合体和模板定义或特化；只有前置声明时查询失败。不会从注释推断数据。

将布局加入 [TypeKnowledge](../tools/dst_knowledge/TypeKnowledge.hpp) 时必须指定构建：

```cpp
#include "ClangLayout.hpp"

using namespace dst::sdk;
TypeKnowledge types;
const BuildScope build{"android64", measured_sha256};
auto layouts = import_android_layouts(header_path);
layouts.observe(types, build, "2.3.1");
auto report = types.review(build);
const auto &field = report.at({"cSimulation::pLuaState", TypeProperty::FieldOffset});
```

`Size`、`Alignment` 以类名为键；`FieldOffset`、`BaseOffset`、`VirtualBaseOffset` 以 `类名::字段或基类名` 为键。调用方负责确认头文件与原始模块摘要的对应关系。导入仅产生 `Observed`，代表给定声明在指定目标上的编译结果，不验证二进制、生成访问器或改变公开类。不同构建分别审查，同构建中的不同值保留为冲突。参见 [布局测试](tests/LayoutTest.cpp)。

## 知识快照与持久身份

`--archive` 用 `dst-sdk-knowledge/v1` JSON 保存离线修订，不是运行时使用的 `.symbols.json`。从仓库根目录运行：

```sh
builds/sdk/dst-sdk --archive save builds/sdk/r1.json r1 \
    --bro sdk/tests/Simulation.bro --id fn-001 'Simulation::Update(float)'
builds/sdk/dst-sdk --archive save builds/sdk/r2.json r2 --from builds/sdk/r1.json \
    --bro sdk/tests/Simulation.bro --bro sdk/tests/Bindings.bro \
    --revise fn-001 'Simulation::Update(float)' 'Simulation::Update(float)'
builds/sdk/dst-sdk --archive show builds/sdk/r2.json fn-001
```

每个 `save` 追加一个名称唯一、独立审查的输入批次。`--from` 保留原修订，但不把旧证据复制进新批次。输出目录必须存在并支持硬链接，输出路径必须是新文件。`show` 不需要 Clang 或原始文件；省略 ID 显示全部修订，指定 ID 只列出明确关联该 ID 的修订，计数仍是整个批次的统计。

- `--id ID KEY` 首次登记人工分配的稳定标识。`--revise ID OLD NEW` 要求 `OLD` 与该 ID 最近一次登记的键一致，`NEW` 必须出现在本批次中。上例键保持不变；确认改名或纠正原型时，把第二个键换成新的完整键。不同重载不要共用 ID。历史键不可转让给其他 ID，不按名称相似度或地址自动合并。未登记的知识也会保存。
- 输入可重复：`--bro 文件` 保存声明键与类型观测；`--symbols 文件` 保存带构建范围的入口证据；`--android64 模块SHA256 头文件` 需要启用 Clang，启用布局组件时还保存编译器推算的布局。摘要必须对应原始模块，不是头文件。保存的来源路径可能是绝对路径，分享前检查。
- [KnowledgeArchive](../tools/dst_knowledge/KnowledgeArchive.hpp) 的 `revisions()` 可按批次访问 `entries`、`types`、`declarations` 和 `identities`。`types.review(build)` 仍遵循构建隔离。快照保留验证状态、原始类型拼写、来源与推导引用，不保存完整 AST、可执行回调、绑定规则或运行时调用权限。它不能代替 `.bro` 源文件；不自动传播验证状态或重新验证依赖。只加载可信快照。

完整用例见 [ArchiveTest.cpp](tests/ArchiveTest.cpp)。

### 比较知识批次

沿用上面的归档，用不依赖 LLVM 的 CLI 即可比较：

```sh
builds/sdk/dst-sdk --archive diff builds/sdk/r2.json r1 r2
builds/sdk/dst-sdk --archive diff builds/sdk/r2.json r1 r2 --id fn-001
```

[diff_knowledge](../tools/dst_knowledge/KnowledgeDiff.hpp) 按属性返回两侧快照，CLI 仅展开变化行。`differences` 和 `unchanged` 统计属性行（含 ID、声明），不是函数数。成功比较返回 0，即使存在差异。

- 两批都登记同一个 ID 时，允许键名、原型不同；只有两边都未登记 ID 的键才按完整键名比较。`new-in-batch` / `missing-in-batch` 仅代表本批有无记录，不推断新增或删除。`--id` 不追认未登记的同名键。
- 每侧自动选唯一构建；多构建时分别传 `--old-build PLATFORM SHA256`、`--new-build PLATFORM SHA256`。不跨平台比较。无构建的一侧只看公共事实。v1 的声明键和 ID 属于整批，构建选择只过滤入口及带作用域的类型事实。
- `changed` 比较规范化值和验证状态的集合，保留未知、被拒绝和冲突的证据，零是有效位置。来源路径、行号、重复次数、原始拼写、入口范围终点的变化不单独算差异。`verified` 描述已有证据，不代表可调用。
- `build-changed` 独立于属性计数，即使 RVA 和布局数字相同也要复核。`review=` 仅提示直接影响，不修改快照、继承验证状态或自动使下游依赖失效。v1 未保存的调用约定、方法标志等无法比较。

## 在 C++ 中执行规则

`dst_sdk_runtime` 的 [Resolution.hpp](runtime/Resolution.hpp) 接受一条已选定的规则、只读字节区间和按用途注册的回调。所有位置都是相对于该区间起点的字节偏移，`0` 有效。以下示例使用合成数据，不涉及游戏进程：

```cpp
using namespace dst::sdk;
const std::vector<std::uint8_t> bytes{0xaa, 1, 0xaa, 2};
auto rules = parse_bindings(R"(bind Example() = sig("AA ??").where(Keep);)", "demo.bro", "win");
Callbacks callbacks;
callbacks.filters["Keep"] = [](Image image, Candidate c) {
    return image[c.current + 1] == 2; // The pattern covers both bytes.
};
auto result = resolve(rules.front(), bytes, callbacks);
// result.raw_hits == 2, result.target() == 2
```

执行前先检查回调注册。`sig` 要求至少一个固定字节，保留重叠命中；`resolve` 回调返回候选偏移列表。每个候选保留原位置 `raw` 和当前位置 `current`。`map` 返回 `std::nullopt` 或 `where` 返回 `false` 仅淘汰该候选。回调负责检查自身额外读取的范围；引擎检查来源、偏移运算和转换结果，越界或回调抛异常则整条规则失败。

所有步骤完成后按目标位置去重。`target()` 仅在唯一成功时有值；`Missing` 表示无原始候选，`Rejected` 表示候选全部被淘汰，`Ambiguous` 保留排序后的多个 `targets` 供诊断。`raw_hits` 始终独立计数。这个离线结果不验证 ABI，也不替代现有 SignatureProvider 的 Hook 策略。完整示例见 [ResolutionTest.cpp](tests/ResolutionTest.cpp)。
