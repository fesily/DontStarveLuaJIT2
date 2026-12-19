# DST SDK 声明检查与 C++ 生成器

[架构提案](../docs/dst-native-sdk-design.md)的声明与绑定前端。独立构建，不需要游戏、注入器或 LuaJIT。

## 运行时与工具边界

| 目标 | 代码 | 职责 |
| --- | --- | --- |
| `dst_sdk_runtime` | [runtime](runtime/) | 解析规则、读取符号库、注册和调用宿主适配器 |
| `dst_sdk_ir` | [compiler](compiler/) | 解析声明与规则，生成 C++ 头文件；不链接运行时和知识库 |
| `dst_sdk_knowledge`、可选 `dst_sdk_clang` | [dst_knowledge](../tools/dst_knowledge/) | 复用声明模型，离线导入、审查、归档和比较；由 `dst-sdk` CLI 统一调度 |

普通 Windows 插件直接使用[逻辑导入库](#windows-x64-导入库)，不链接 `dst_sdk_runtime`。以下是**宿主**独立集成绑定运行时的方式，不包含模块发现、会话、生命周期或平台加载器。已有 `DstSdk.hpp`、`DstBindings.hpp` 时，只需要 `sdk/CMakeLists.txt`、`sdk/runtime/`、`sdk/common/`：

```cmake
set(DST_SDK_BUILD_TOOLS OFF)
add_subdirectory(sdk)
target_include_directories(my_host PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/generated")
target_link_libraries(my_host PRIVATE dst_sdk_runtime)
```

将生成头所在目录替换为实际路径。此模式不配置 Broma、Clang 导入器或知识工具。编译器与运行时共享 [BindingTypes.hpp](common/include/BindingTypes.hpp)；符号库与离线工具共用 JSON 读取代码。运行时仍需要 C++20 和 `nlohmann_json`，后者优先使用本地包，未找到时由 CMake 下载固定版本。见[独立消费测试](tests/standalone/CMakeLists.txt)。

## 独立模块宿主

[Module Host](../src/ModuleHost/CMakeLists.txt) 是宿主侧静态库，管理准入、会话与生命周期。嵌入工程可直接使用：

```cmake
add_subdirectory(src/ModuleHost)
target_link_libraries(my_host PRIVATE dst_module_host)
```

已有 `dst_sdk_runtime` 时复用它，否则仅构建 SDK 运行时子集。无需 Injector、Broma、LLVM 或 CTest。直接构建可用 `cmake -S src/ModuleHost -B builds/host`，再执行 `cmake --build builds/host --target dst_module_host`。仓库根工程也注册了同名可选目标，尚未在生产 Injector 中启用。

只消费已有模块信息不需要 Gum。调用 `discover_modules` 前须在配置运行时时启用[文件读取器](#可选的-frida-gum-导入读取器)；宿主自行引入运行时且已有 `Frida::Gum` 时默认启用。平台加载、链接核验与回调执行仍由嵌入方提供。见[独立消费测试](tests/host/CMakeLists.txt)。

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

`sig` 接受空格分隔的两位十六进制字节或 `??`；`resolve` 指定无需特征码的候选提供者；`symbol("...")` 指定游戏原生符号名，不改变 SDK 导入名。后续步骤按顺序保存：`offset` 是有符号 32 位十进制或十六进制偏移，`map` 转换候选，`where` 筛选候选。回调为带可选命名空间的名字，不支持内嵌 C++。

`symbol` 接受非空字符串，支持 `\"` 和 `\\`，禁止 NUL 和换行，不限定平台修饰名语法。例如 `symbol("?Update@Simulation@@QEAAXM@Z")`。宿主实现 `Callbacks::lookup_symbol(Image, std::string_view)`，只在传入镜像中查找，返回相对 `image.data()` 的字节偏移列表。宿主负责地址转换和镜像身份校验，不能直接返回进程地址。相同最终位置去重，不同位置报告歧义。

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

LLVM 安装包含 `llvm-nm` 时，`sdk-native-*` 将 [NativeProbe](tests/NativeProbe.cpp) 交叉编译为 Windows COFF 和 Linux ELF 目标文件，比对九个游戏契约符号与一个 Loader 查询符号。该测试不运行 Windows/Linux 插件，也不代表已用 `cl.exe` 验证。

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

使用同一次生成的头文件和 `.def`，打包到空目录并完整分发。契约摘要覆盖公开头和导入目录头，不校验 `.def` 与它们是否一致。包内有 `include/` 下的 `DstSdk.hpp` 和 `DstModule.hpp`、`lib/windows-x64/` 下的 `DstSDK.lib` 和 `DstSDK.def`、`cmake/` 下的 `DstSDKConfig.cmake`、`DstSDKModule.cmake`、`DstSDKContract.cpp` 和 `DstModule.cpp`。普通插件只链接 `DstSDK::SDK`，不需要 `llvm-nm`、实现模块或其导入库。`.lib` 描述逻辑契约，**不提供运行时实现**。开发包不分发 `DstSDK.dll`；仅靠系统加载器仍会按此文件名查找依赖。

Ninja 和 LLVM 工具齐全时，`sdk-windows-package` 使用 `clang-cl`、`lld-link` 构建两个独立 PE 测试插件，`llvm-readobj` 检查提供库名和按需导入的 3 / 10 个名字。启用 Gum 时再用 `dst-sdk-pe-reader` 核对名字；若 Gum 与 libclang 宿主架构不同，可在编译器构建中指定 `-DDST_SDK_PE_READER=/path/to/dst-sdk-pe-reader`。该测试不执行 PE 文件。

### 第三方 C++ 契约

启用 `DST_SDK_CLANG_ROOT` 后，可直接用单个普通 C++20 头文件发布独立 SDK，不需要 `.bro` 输入。例如 [profiler.hpp](tests/extension/profiler.hpp) 声明 `namespace profiler` 下的两个 `Begin` 重载和返回 `Sample` 的 `End`：

```sh
dst-sdk --extension profiler sdk/tests/extension/profiler.hpp \
    --target x86_64-pc-windows-msvc --emit-cpp out/profiler
cmake -DINPUT=out/profiler -DEXTENSION=profiler -DPREFIX=out/package \
    -P sdk/cmake/PackageWindows.cmake
```

首版用顶层命名空间作为契约 ID。头文件须自包含且不引入其他文件；支持外部自由函数声明、重载、数据记录、纯虚接口、枚举和类型别名。不单独导出接口方法，不支持模板、内联函数实现、变参或全局变量。公开头保留原始声明，不通过 Broma 重建 C++ 类型。目标编译器负责生成链接名；不同 ABI 必须分别生成。头文件和 `profilerImports.hpp` 共同决定契约摘要，`profilerBindings.hpp` 提供宿主使用的 `dst::sdk::generated::profiler::symbols()`，不生成游戏适配器。

将 `profiler_DIR` 指向分发包的 `cmake/`，消费者和实现方可以在各自工程中使用：

```cmake
find_package(profiler CONFIG REQUIRED)
add_library(client MODULE Client.cpp)
target_link_libraries(client PRIVATE profiler::SDK)

# Provider project, requires llvm-nm
dst_sdk_windows_implementation(metrics profiler::SDK Provider.cpp)
```

`client.dll` 只导入逻辑名 `profiler.dll`，开发包提供 `profiler.lib`，不分发该 DLL。`metrics.dll` 的实际实现导出由构建工具提取。模块描述仍由最终目标自动生成。

同一个 Windows 模块可以消费或实现多份契约。每个包独立安装，最终目标只编译一份模块头，各包的记录由 COFF 链接器按契约 ID 排序合并。实现方传入带引号的 CMake 列表，工具从所有列出的 `.def` 中提取本模块实际定义的导出：

```cmake
find_package(DstSDK CONFIG REQUIRED)
find_package(profiler CONFIG REQUIRED)
add_library(mixed MODULE Client.cpp)
target_link_libraries(mixed PRIVATE DstSDK::SDK profiler::SDK)
dst_sdk_windows_implementation(combined "profiler::SDK;DstSDK::SDK" Provider.cpp)
```

宿主从可信生成目录取得每份契约的摘要与类型表，不从待加载模块获取期望值：

```cpp
ds::plugin::ContractCatalog catalog{dst::sdk::PluginFormat::Pe, dst::sdk::ModuleArch::X64};
catalog.add("DstSDK", engine_digest, dst::sdk::generated::symbols());
catalog.add("profiler", profiler_digest, dst::sdk::generated::profiler::symbols());
auto scan = ds::plugin::discover_modules(paths, &catalog.symbols);
auto inputs = ds::plugin::prepare_modules(scan.modules, catalog.target, roots, authorize);
auto admitted = ds::plugin::plan_available_modules(catalog.table, inputs, "win", image);
```

目录拒绝大小写冲突的 ID、重复规范键和重复链接名。所有声明的契约都要通过摘要检查，即使链接器删掉了未使用的调用；只有实际导入产生符号依赖。宿主须提供完整目录才能识别第三方符号。`sdk-extension-package` 交叉构建单契约和双契约 PE，仅在配置 Gum 读取器时执行离线发现与规划，不执行 Windows 加载。

### 类型化服务入口

扩展编译器识别同一命名空间里的 `IName* GetName()`。返回值必须是指向已定义纯虚接口的非 const、非 volatile 指针；接口只包含公开纯虚方法，可带 protected 非虚默认析构。普通数据指针、`CreateName()` 或带参数的重载不自动成为服务。接口方法通过虚表调用，只有访问函数需要导出。

```cpp
namespace profiler {
    struct IProfiler {
        virtual void Begin(unsigned id) = 0;
    protected:
        ~IProfiler() = default;
    };
    IProfiler* GetProfiler();
}
```

强依赖链接 `profiler::SDK`，直接调用 `profiler::GetProfiler()`。可选消费者在 Windows 使用 `target_link_libraries(client PRIVATE DstSDK::SDK profiler::Optional)`。`Optional` 只提供头文件，不引入 `profiler.dll` 或强制扩展契约记录。查询函数从逻辑 `DstSDK.dll` 导入，模块描述仍要求基础 SDK 摘要精确匹配。新增查询入口改变了基础契约，旧模块需重新编译。

```cpp
#include <profilerQuery.hpp>

void on_frame() {
    if (auto *p = dst::sdk::query<profiler::IProfiler>())
        p->Begin(42);
}
```

`available<T>()` 不加载，`find<T>()` 只访问已就绪模块，`query<T>()` 可以启动依赖。三者调用基础 SDK 的 `dst::LookupService`，由 Loader 校验完整扩展契约摘要，再按接口类型定位访问函数，使用与强导入相同的选择策略。其他无关导出不必存在。`ModuleOperations::accessor` 负责校验所选模块和目标导出地址；只缓存函数地址，不缓存返回对象。访问函数允许返回空，实例由 Provider 管理，消费者不得删除。禁止跨模块抛异常。无需 RTTI、运行期注册或跨模块比较 `type_info`。

`ModuleSession::start()` 在宿主线程上绑定当前会话，每线程只允许一个活动会话；必须在同一线程启动、关闭和销毁。没有活动会话的线程、启动前或关闭后，查询返回空。macOS 测试通过独立消费者动态模块实际调用 Loader 导出；Windows 仅离线核对导入，尚未接入生产加载器。

### 编译期模块描述

Windows 开发包的 `DstSDK::SDK` 为最终 `MODULE` / `SHARED` 目标自动编译一次 `DstModule.cpp`，包括 `dst_sdk_windows_module()` 生成的模块。默认 ID 为目标名，版本为 `0.0.0`。以下属性均可省略，例如让有生命周期的 Provider 按需启动：

```cmake
set_target_properties(MyPlugin PROPERTIES
    DST_SDK_MODULE_ID example.profiler
    DST_SDK_MODULE_VERSION 1.2.0
    DST_SDK_STARTUP ON_DEMAND)
```

其他构建系统只需在一个 C++20 编译单元里包含包内的 `DstModule.hpp` 并使用下列宏。不要与 CMake 自动生成方式叠加。

```cpp
#include <DstModule.hpp>
DST_SDK_MODULE("example.core", "1.2.0");
```

`DST_SDK_MODULE` 使用 `DEFAULT`。模块自身同时导出 `DstModuleInitialize` 和 `DstModuleShutdown` 则参加生命周期，默认自动启动；两者都没有则只链接，默认按需加载；仅有一个则拒绝。显式策略 `ON_DEMAND` 或 `AUTOMATIC` 只改变选根，不改变是否有回调。例如 `DST_SDK_DESCRIBE("example.config", "1.0.0", ON_DEMAND);`。

需要生命周期的模块在一个编译单元中定义以下入口。宏提供 C 链接名和平台导出属性，不生成模块描述，不需要 `PluginSdk.h` 或宿主 API 表。

```cpp
#include <DstModule.hpp>

DST_MODULE_INITIALIZE { // extern "C" bool DstModuleInitialize()
    return true;
}

DST_MODULE_SHUTDOWN { // extern "C" void DstModuleShutdown()
}
```

所需能力通过 SDK 正常导入。异常不得穿过模块边界。初始化失败时模块自行清理部分创建的资源并返回 `false`，宿主不会为它调用关闭入口。离线入口名称不证明 ABI 正确；宿主仍需审核签名并在链接时核对地址来源。新 SDK 模块不得导出旧 `ds_plugin_sdk_version` 或 `ds_plugin_register_v1`；非 SDK 插件仍由原宿主处理。

从原生 `--emit-cpp` 输出单独生成描述头：`cmake -DINPUT=out/native -DOUTPUT=out/native -P sdk/cmake/GenerateModule.cmake`。手动宏生成单契约描述。PE / ELF `.dstsdk` 或 Mach-O `__DATA_CONST,__dstsdk` 中的 v5 描述包含一个 112 字节头和至少一条 128 字节记录，记录数由段长确定，无指针或初始化回调。旧版必须重新编译。无 SDK 符号引用的显式依赖由宿主在 `prepare_modules` 之后、规划之前填入 `inputs.manifests.at(id)`，不写入模块描述。

| 字节偏移 | 内容 |
| --- | --- |
| 0–8 | ASCII `DSTSDK`，格式版本 5，头长度 112、记录长度 128 各一字节 |
| 9–15 | 各一字节：契约主次版本 1、0，平台（Windows 1 / Linux 2 / macOS 3），架构（x64 1 / ARM64 2），C++ ABI（MSVC 1 / Itanium 2），保留字节 0，启动策略（按需 0 / 自动 1 / 默认 2） |
| 16–79、80–111 | 模块 ID 和版本，非空、零结尾并补零，限 ASCII 字母、数字及 `._+-`，最长分别为 63、31 字节 |
| 112 起，每条记录前 64 字节 | 唯一契约 ID（`DstSDK` 或扩展命名空间），零结尾并补零 |
| 每条记录后 64 字节 | 分别对公开头、导入表头求 SHA-256，再将两个小写十六进制结果用 `:` 拼接后求 SHA-256，存储小写十六进制 ASCII |

摘要标识生成时的整份契约，格式变化也会改变它。它不证明模块可信、实际编译参数一致或布局兼容。

### 离线模块发现

启用 Gum 后调用 [discover_module(path)](runtime/GumImports.hpp)。它从同一份文件快照计算 SHA-256，检查目标、唯一描述段、身份、契约摘要格式和生命周期入口，并返回实际 SDK 导入和候选导出。支持 AMD64 PE DLL、64 位小端 ELF 共享库和单架构 Mach-O dylib / bundle（x64 或 ARM64）。不扫描目录，不加载模块。旧的 `read_sdk_imports` 和 `inspect_windows_module` 只检查符号，不要求描述。

宿主从允许加载的文件中选出本批候选，将发现结果交给 [prepare_modules](../src/ModuleHost/ModuleDiscovery.hpp)：

```cpp
auto scan = ds::plugin::discover_modules({plugin_path, core_path});
std::map<std::string, ds::plugin::ModulePolicy> policies;
policies["example.config"].startup_override = dst::sdk::StartupPolicy::OnDemand;
auto inputs = ds::plugin::prepare_modules(scan.modules, expected_contract, {}, authorize, policies);
inputs.providers.native = check_native;
inputs.available_services = {"Logger"};
// For admission diagnostics only. For execution, use ModulePlan::build below instead.
auto admitted = ds::plugin::plan_available_modules(table, inputs, platform, image);
```

`expected_contract` 来自宿主可信 SDK，包含格式、架构和按契约 ID 索引的摘要。SDK 升级要求使用该契约的模块重新编译，不按符号尝试兼容旧模块。`authorize(module)` 按文件身份返回该模块的逐符号审核回调（`decltype(dst::sdk::CompiledProvider::check)`），空回调表示不列为提供库，不等于禁止其作为已启用消费者加载。发现后文件可能变化，加载时需重新核对身份。

- `scan.rejected` 按路径记录读取或描述失败。`admitted.excluded` 按 ID 记录 `Incompatible`（目标或契约不匹配）、`Rejected`（非法、重复 ID 或未知根）和 `Unsatisfied`（符号依赖未满足，包括循环）。同 ID 的冲突文件全部拒绝。
- `admitted.bindings` 只包含可用根和它们实际需要的提供库。没有可用根时为空，不调用加载器。已选提供库的依赖失败沿引用关系传播，不重新选择实现。无关根共用同一份符号选择。`admitted.link_only` 只保留最终计划中的纯实现模块。
- 直接使用 `plan_modules()` 仍是整批严格规划。宿主配置错误和异常不会被当成普通依赖缺失。准入阶段的局部排除不保证加载后的局部恢复。

`prepare_modules` 第三个参数是额外显式请求的根。宿主禁用优先于显式请求，显式请求优先于启动策略；未覆盖时使用模块默认策略。`Automatic` 和显式请求构成初始根，`OnDemand` 只在被选为符号实现或唯一服务提供方时进入计划。纯实现库即使自动加载也没有启动回调。

原生服务直接通过 SDK 导入发现，无须重复填写服务名。带生命周期的 Provider 默认要求先启动再使用其导出。只有确认全部导出均不依赖自身启动时，宿主才可设置 `ModulePolicy::sdk_exports_require_start = false`。这不会取消启动，也不会屏蔽上游依赖：例如 `client → 纯链接库 → logger` 仍要求 `logger` 先于 `client` 启动。不得在动态库构造期间调用要求就绪的接口。

显式服务依赖（如无符号引用的启动副作用）先匹配宿主已发布的 `available_services`，否则在启用且兼容的候选中按名称精确匹配。缺失或多义会排除消费者。服务提供方作为额外链接根纳入同一次符号规划。链接与 `admitted.startup_order` 分别排序；显式依赖与 SDK 就绪要求合并后成环也会拒绝。普通 SDK 函数调用不会隐式加载模块。

### 宿主执行计划

完成发现和 `prepare_modules` 后，调用 [ModulePlan::build](../src/ModuleHost/ModulePlan.hpp) 一次。它已包含准入，不必先单独调用 `plan_available_modules`。`links()` 只含物理模块，`startup_order()` 保留准入时的启动顺序，`initial()` 和 `requests()` 分别记录初始与按需激活范围。初始范围不能从 `links().roots` 推断，因为按需请求也可以引入显式服务根。`excluded()` 保留未准入原因。

### 按需查询

[ModuleSession](../src/ModuleHost/ModuleSession.hpp) 接收计划和宿主操作。执行阶段通过 `session.plan()` 只读访问同一份计划，模块阶段、失败记录及已解析的访问函数地址不写入计划。

```cpp
auto plan = ds::plugin::ModulePlan::build(catalog, std::move(inputs), platform, image);
ds::plugin::ModuleSession session(std::move(plan), ops);
if (!session.start()) {
    // Inspect session.failures() and session.blocked() before deciding whether to continue.
}
// On the host thread, with profilerQuery.hpp:
if (auto *profiler = dst::sdk::query<profiler::IProfiler>()) {
    profiler->Begin(42);
    auto sample = profiler->End();
}
session.shutdown(stop);
```

规划器只为编译器识别的服务访问函数建立虚拟消费者，与实际强导入一起选择实现。普通函数不会因出现在目录中就触发审核。`plan.requests()` 以 `{契约 ID, 接口限定名}` 为键，保存完整契约摘要、选定模块、访问函数链接名和激活闭包。`plan.unavailable()` 记录未能规划的服务，`plan.excluded()` 记录被排除的模块。两者都不表示运行期激活结果。

- `available<T>()` 检查访问入口和依赖是否可用，不加载模块。它不能保证初始化成功或实例非空。
- `find<T>()` 只访问已就绪的服务；`query<T>()` 可同步激活预先选定的依赖。二者返回 Provider 管理的接口指针或空指针，不重新扫描、解析规则或改选实现。宿主仍需核对文件身份、符号来源和 ABI。
- 单线程执行。初始化期间只能查询已就绪的能力，不递归启动新模块。加载、链接、初始化失败记录在 `failures()`；涉及失败模块的请求不再尝试，其他闭包可继续使用。
- `start()` 合并全部准入启动根的依赖。加载或链接失败沿导入和激活依赖传播；初始化失败只沿启动就绪依赖传播，包括经纯链接库传递的有状态依赖和显式服务依赖。`blocked()` 将被阻断模块映射到首个导致阻断的失败模块 ID，不混入 `failures()`。已完成的阶段不回滚。
- 初始批次有运行期失败时，`start()` 继续执行不受影响的模块，最后返回 `false`。会话仍绑定当前线程，可查询完整闭包正常的服务，宿主仍须调用 `shutdown`。加载前的排除单独见 `excluded()`。
- `shutdown` 开始时即关闭查询，按实际成功启动的逆序停止，遇错即停，模块不卸载。可选查询不建立停机顺序保证，不要在退出回调中使用缓存的可选实例。退出时仍需使用的服务应采用强导入并保留 Provider 的启动就绪要求。

`sdk-module-session` 验证共享依赖、显式服务、重入和各阶段失败。`sdk-loader-query` 使用测试宿主提供的目录与授权数据，实际 `dlopen` 扩展、调用重载和读取返回结构体；不代表生产宿主已接入。

`sdk-windows-package` 配合 Gum 读取器从 PE 发现结果生成链接计划；`sdk-loader-descriptors` 核对本机插件与纯实现库，Linux 交叉测试在另有 `ld.lld` 时检查已链接的 ELF 共享库。这些测试未替换生产插件发现流程。

### Windows 虚拟模块契约

`DstSDK.dll` 是导入表中的逻辑名称。实现模块可以像插件一样消费契约，同时导出自己的实现。用已分发的开发包即可构建，无需生成目录：

```cmake
find_package(DstSDK CONFIG REQUIRED)
dst_sdk_windows_module(dst-sdk-core Core.cpp)
```

此命令使用 `llvm-nm` 从 `dst-sdk-core_objects` 的实际定义中提取与契约匹配的导出，并将 `dst-sdk-core` 链接到完整导入库。它是 CMake `MODULE` 目标，不能作为其他消费者的链接目标。物理文件名应与 `DstSDK.dll` 区分。模块内部已满足的引用不是外部依赖。宿主根据实际导入和授权策略选择实现。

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

### Windows 物理链接对照测试

`sdk-windows-package` 先在不定义任何实现模块的工程中构建消费者，再独立构建实现模块和[测试专用物理依赖](tests/windows/PhysicalFixtures.cmake)。后者用同一插件源码和测试专用导入库生成对照组 `physical_plugin.dll → dst-sdk-core.dll → DstSDK.dll`。在 Windows x64 上执行 `ctest -R sdk-windows-loader -V`，或将 `windows-package/consumer` 中的 DLL 放在同一目录，使用 64 位 Python 3.8+ 运行 `python sdk/tests/windows/check_loader.py <目录>`。该测试只用系统加载器，不接入游戏或重写导入：

- 加载物理插件后核对两个依赖的路径，再交替调用嵌套插件和直接插件。期望 `42, 42, 43, 43, 44`，验证两条调用路径共享 `Inspect` 更新的计数器。
- 保持上述库已加载，再加载 `virtual_plugin.dll`。物理 `DstSDK.dll` 没有 `LocalOnly` 导出，期望 `ERROR_PROC_NOT_FOUND`（127），其他错误不算通过。

[Windows Loader CI](../.github/workflows/sdk-windows-loader.yaml) 将 Linux 上交叉构建并检查过的同一批 DLL 交给 Windows 执行。只有执行作业通过才算完成 Windows 运行验证。

启用 Gum 后，宿主可在加载前调用 `inspect_windows_contract(plugin, provider)`。它要求两个 PE 都是 AMD64，按文件名检查 `DstSDK.dll`，拒绝该库的序号导入以及从其他 DLL 导入的 SDK 名字。`imports` 保留该库的全部具名导入，`missing_exports` 列出没有常规非零导出的名字（包括转发导出）。缺失时应停止加载；通过时仍应把全部 `imports` 交给 `plan_imports` 检查契约和宿主策略。文件名和导出覆盖不证明 DLL 可信、ABI 兼容或实际加载路径正确。

测试提供库仅实现 `Add`、`HasSimulation` 和 `Inspect`。Gum 测试分别验证三个导入全部满足、十个导入缺七个，以及同名函数来自 `Other.dll` 被拒绝。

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

`sdk-gum-dependencies` 从两个测试动态库中读取导入，验证 `LocalOnly()` 间接要求 `Add(int,int)`，并通过系统链接器实际调用。规划器本身不加载模块、不转换地址，也不负责实现 Windows 逻辑导入绑定。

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
- `HostTarget` 指向已驻留宿主的同名导出，不产生模块依赖。`ModuleSession` 自动声明 `service_lookup_key`；直接使用规划器时通过 `Providers::host_exports` 指定已提供的宿主专属键。Provider 不得实现 `LookupService`，Windows 自动导出工具目前不拦截该定义。缺失或存在同名候选提供库均拒绝绑定，不回退到游戏地址。
- `NativeTarget::image_offset` 是相对定位输入镜像的位置，零有效，不是函数指针。宿主仍需确保所用镜像及其地址映射正确。

例如 Windows 测试的顺序为 `core`、`virtual_plugin`。`core` 的 `Add` 指向模拟镜像位置 0，`virtual_plugin` 的 `LocalOnly` 指向 `core` 的同名导出。计划独立持有这些数据，不依赖原始 `BindingPlan` 的生命周期。

根插件 ID 必须非空，不能与 `native` 或已选提供库重名。未就绪、缺少实现选择（包括有导入的旧 `plan_imports()` 结果）或依赖顺序不完整时，转换抛出 `std::invalid_argument`。此阶段不加载模块、不执行链接或初始化；符号依赖顺序不表示生命周期约束。

### 多根模块集合

宿主将进程内本次启用的根模块一起提交给 `plan_modules()`。`plugins` 保存普通根插件的实际 SDK 导入名；已授权的编译模块如需主动纳入计划，只在 `active_providers` 中列出 ID，复用 `providers.compiled` 里的导入，不重复声明。根身份不决定是否执行插件启动回调。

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

至少需要一个根。普通根 ID 不得与任何已注册编译模块重名；主动提供库必须已注册。任一根导入未知名字，整批在定位和审核前停止，`unknown_dependencies[id]` 保留来源。`direct` 为根需求并集，`module_imports` 保留各模块自己的需求。每个规范键共用一次选择，未选中且未列为根的模块不参与。独立规划之间没有进程全局状态。

`LinkPlan::roots` 标识全部根，不能根据 `modules.back()` 推断。即使根没有导入也会保留；同时作为根和依赖的提供库只出现一次。将整份计划交给一个 `ModuleLifecycle` 实例激活，避免为不同插件重复启动共享模块。

### 宿主模块生命周期

[ModuleLifecycle](../src/ModuleHost/ModuleLifecycle.hpp) 直接执行 `ModulePlan`，不重新排序。独立调用 `activate()` 仅执行 `initial()`；有按需请求时使用会话。若只提供外部 `LinkPlan`，构造函数通过 `ModulePlan::from_links` 检查链接顺序和服务图，将全部模块纳入初始范围，不生成查询请求。宿主对计划内每个模块明确二选一：

- 在 `manifests` 中提供 `ModuleManifest`：参加初始化排序。空清单也代表有生命周期。这是宿主内部策略，不要求插件另写清单。
- 在第四个参数 `link_only` 中列出 ID：只加载和链接，成功后停在 `Linked`。可以消费和提供 SDK 符号。整批都是此类模块时可省略初始化和关闭回调。

例如 `ModuleLifecycle session(plan, {{"plugin", {}}}, {}, {"base", "derived"});` 只有根插件初始化。两种身份冲突、均未指定、服务缺失、重复提供或启动依赖成环都会在加载前拒绝。外部已发布的服务由第三个参数 `available_services` 指明。

1. 按链接计划逐个 `load`，整批完成后再逐个 `link`。
2. 所有链接成功后，按 SDK 就绪要求和显式服务依赖逐个 `initialize`，直接调用 `DstModuleInitialize()`。成功后从 `Linked` 进入 `Running`，此时依赖该模块的消费者才可使用其有状态导出。
3. 独立调用 `activate()` 时，初始化返回 `false` 或宿主操作抛出异常即停止执行并返回 `false`，区别于 `ModuleSession` 的局部隔离。`failure()` 给出模块、尝试进入的阶段和错误，`phase(id)` 保留最后完成的阶段。每个实例只允许单线程执行一次；不回滚已发布的服务，不自动卸载句柄。
4. 宿主退出时先停止外部调用，再显式调用一次 `shutdown(stop)`。即使启动中途失败，也只逆序停止已到达 `Running` 的模块。成功后标记 `Stopped`；首个停止异常中断后续操作以保留依赖，`shutdown_failure()` 单独记录错误。模块保持驻留，但停止后不得再调用依赖其状态的接口。SDK 返回的借用对象按各自契约失效，不随模块驻留延长。

`sdk-module-lifecycle` 用模拟宿主操作验证阶段顺序和失败行为。该组件不进入 `dst_sdk_runtime`，尚未替换注入器现有的 `DynamicPluginLoader` 或 `PluginHost`，也不管理操作系统在加载期间执行的初始化代码。

### 系统加载器验证

配置 `DST_SDK_CLANG_ROOT` 后，macOS 和 Linux 支持的单架构本机构建可运行 `ctest -R sdk-loader --no-tests=error -V`。独立[测试宿主](tests/loader/Host.cpp)不预链接提供库。测试用 `nm -u` 读取 SDK 导入，按同一次构建的原生 C++ 契约规划模块。系统在 `dlopen` 时完成绑定，生命周期中的 `link` 只核对结果。

逻辑组：插件和中间模块只使用生成的头文件，保留未定义引用（macOS 测试使用 `-undefined dynamic_lookup`）。`otool -L` 或 `readelf -d` 检查宿主和两份消费者没有对测试提供库的物理依赖。宿主依计划顺序以 `RTLD_NOW | RTLD_GLOBAL` 加载提供库，最后以 `RTLD_NOW | RTLD_LOCAL` 加载插件。

- `sdk-loader-logical-base` 和 `sdk-loader-logical-other`：不同进程复用同一份插件和中间模块，分别将两个实现文件映射到计划中的 `base`，检查实际来源及 `plugin_tick → LocalOnly → Add` 的结果 42。不测试进程内热切换。
- `sdk-loader-logical-services`：中间模块和根插件都提供生命周期入口。核对实际初始化顺序、调用结果 42、逆序关闭和各模块内部状态。
- `sdk-loader-logical-collision`：先全局加载另一份同名实现，再按计划加载 `base`。只接受中间模块的 `Add` 来源不符且初始化次数为零，普通加载失败不算通过。

物理对照组：模块显式链接下游实现，全部使用 `RTLD_NOW | RTLD_LOCAL`。

- `sdk-loader-direct-chain`：基础库仅提供符号，中间库和根插件使用成对的原生入口。根插件在初始化时及初始化后直接调用 `LocalOnly()`，后者调用基础库的 `Add(10, 32)`，两次均应返回 42。
- `sdk-loader-provider-mismatch`：计划选中另一份同名导出实现，但中间库仍依赖原来的库。测试要求在任何显式初始化之前报告 `Add` 的提供库不匹配。

测试模块专门导出 `fixture_import` 返回所引用的函数地址，宿主将它与计划目标的 `dlsym` 结果比较，并用 `dladdr` 核对导出文件。该探针不属于 SDK 接口，不能用于任意未插桩模块。系统可能在检查前就加载额外依赖并执行构造函数，因此检查不是加载前授权，也不实现 Windows 虚拟导入重定向。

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
