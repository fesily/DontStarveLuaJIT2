# Native SDK

原生 SDK 的声明编译、绑定和模块加载框架。独立构建，不需要游戏、注入器或 LuaJIT。下文以 [DST 产品](../../docs/dst-native-sdk-design.md) 为例。

## 升级到 v6

框架 API 使用 `native_sdk`，宿主 API 使用 `native_sdk::host`。产品的命名空间和 ABI 由 `native_sdk_define` 指定，不决定框架服务入口 `native_sdk::abi_v1::LookupService` 的名称。查询入口仍通过产品逻辑库导入。

v5 与 v6 不兼容。请在空目录重新生成开发包，同步重编 Loader、Provider 和插件。将 `DstModule.hpp` 改为 `NativeModule.hpp`，模块宏改为 `NATIVE_SDK_MODULE` / `NATIVE_SDK_DESCRIBE`，生命周期宏改为 `NATIVE_MODULE_INITIALIZE` / `NATIVE_MODULE_SHUTDOWN`。Windows 模块属性使用 `NATIVE_SDK_MODULE_ID`、`NATIVE_SDK_MODULE_VERSION`、`NATIVE_SDK_STARTUP`。加载器拒绝旧描述符，也拒绝带旧生命周期导出的新模块，不回退到旧协议。

## 运行时与工具边界

| 目标 | 代码 | 职责 |
| --- | --- | --- |
| `native_sdk_runtime` | [runtime](runtime/) | 解析规则、读取符号库、注册和调用宿主适配器 |
| `native_sdk_framework` | [framework](framework/) | 模块准入、依赖规划、服务查询和生命周期调度 |
| `native_sdk_ir` | [compiler](compiler/) | 解析声明与规则，生成 C++ 头文件；不链接运行时和知识库 |
| 可选 `native_sdk_clang` | [ClangAnalysis](compiler/ClangAnalysis.hpp)、[ClangTarget](compiler/ClangTarget.cpp) | 分析手写声明、生成目标 ABI 的链接名和扩展契约 |

`native-sdk` 仅负责声明查询、绑定和生成。原有 `--types`、`--layout`、`--knowledge`、`--archive` 已迁至独立的 [dst-knowledge](../../tools/dst_knowledge/README.md)，参数不变。编译器不再构建或链接知识工具。

普通 Windows 插件直接使用[逻辑导入库](#windows-x64-导入库)，不链接 `native_sdk_runtime`。以下是**宿主**独立集成绑定运行时的方式，不包含模块发现、会话、生命周期或平台加载器。已有 `DstSdk.hpp`、`DstBindings.hpp` 时，只需要 `3rd/native-sdk/CMakeLists.txt`、`3rd/native-sdk/runtime/`、`3rd/native-sdk/common/`：

```cmake
set(DST_SDK_BUILD_TOOLS OFF)
add_subdirectory(3rd/native-sdk)
target_include_directories(my_host PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/generated")
target_link_libraries(my_host PRIVATE native_sdk_runtime)
```

将生成头所在目录替换为实际路径。此模式不配置 Broma、Clang 导入器或知识工具。编译器与运行时共享 [BindingTypes.hpp](common/include/BindingTypes.hpp)；符号库与离线工具共用 JSON 读取代码。运行时仍需要 C++20 和 `nlohmann_json`，后者优先使用本地包，未找到时由 CMake 下载固定版本。见[独立消费测试](tests/standalone/CMakeLists.txt)。

## CMake 定义 SDK

启用 `DST_SDK_BUILD_TOOLS` 后，产品项目通过 [NativeSdk.cmake](cmake/NativeSdk.cmake) 定义生成目标：

```cmake
add_subdirectory(3rd/native-sdk)
native_sdk_define(NAME AtlasSDK NAMESPACE atlas ABI 7)
native_sdk_bindings(AtlasSDK
    PLATFORM android64 TRIPLE aarch64-linux-android21
    DECLARATIONS declarations/core.bro
    BINDINGS bindings/android64/core.bro)
target_link_libraries(my_host PRIVATE AtlasSDK native_sdk_runtime)
```

`AtlasSDK` 是传递生成依赖、头文件目录和 C++20 要求的接口目标，不是物理实现库。`NAME` 是契约 ID 和 Windows 逻辑库名，原生声明使用 `atlas::sdk_v7`。生成头文件名沿用 `DstSdk.hpp`、`DstImports.hpp`、`DstBindings.hpp`，每个产品使用独立目录。版本化产品的 Loader 注册时应提供对应的保留名称识别函数。

每个目标调用一次 `native_sdk_bindings`，输入相对源码目录，`OUTPUT` 相对构建目录。输出目录和 `BUILD_TARGET` 默认均为 `<NAME>-contracts`；用 `get_target_property(out AtlasSDK NATIVE_SDK_OUTPUT)` 取得绝对路径。`PLATFORM` 指定绑定规则所属平台。`TRIPLE` 需要 `DST_SDK_CLANG_ROOT`，启用原生修饰名与 `NativeModule.hpp`，可通过 `DIGEST_HEADER` 和 `DIGEST_MACRO` 同时生成摘要头。不指定 `TRIPLE` 时只生成通用声明和元数据。

## 独立模块宿主

[SDK Framework](framework/include/ModuleRuntime.hpp) 是宿主侧静态库。嵌入时在运行时子集之外保留 `3rd/native-sdk/framework/`：

```cmake
set(DST_SDK_BUILD_TOOLS OFF)
add_subdirectory(3rd/native-sdk)
target_link_libraries(my_host PRIVATE native_sdk_framework)
```

`src/ModuleHost` 只保留 CMake 兼容入口，`dst_module_host` 为链接别名。直接构建可用 `cmake -S 3rd/native-sdk -B builds/host -DDST_SDK_BUILD_TOOLS=OFF`，再执行 `cmake --build builds/host --target native_sdk_framework`。无需 Injector、Broma、LLVM 或 CTest。

平台动态库使用 [ModuleLoader](framework/include/ModuleLoader.hpp)，构建入口会编入框架的会话驱动：

```cmake
native_sdk_add_loader(my_loader ENTRY Entry.cpp BACKEND Backend.cpp Image.cpp Binder.cpp)
```

`ENTRY` 在同一线程通知 `native_sdk::host::start_loader()` 和 `shutdown_loader()`。平台实现 `native_sdk::host::configure_loader()`，返回契约目录、运行选项和后端，不持有会话。每个 Loader 只启动一次，文件拒绝、模块排除或部分启动失败都会返回 `false`，仍须通知关闭。见[驱动测试](tests/LoaderEntry.cpp)。

嵌入式宿主和测试可直接构造 `ModuleRuntime`，不接受外部计划或已批准的模块。`PlatformBackend` 提供离线检查、映射、绑定和服务入口查找。使用 Gum 时可直接设置 `backend.inspect = native_sdk::inspect_module`，其他后端返回同样的原始 `ModuleInspection`。见[独立消费测试](tests/host/CMakeLists.txt)和[后端测试](tests/FrameworkTest.cpp)。

## 完整工具构建

默认开启 `DST_SDK_BUILD_TOOLS`。[内置 Broma](compiler/broma) 基于 geode-sdk/Broma 的 `6a3aee7d4f56179e9cb8596d61d94f38ed3fd6d2`，保留[原许可证](compiler/broma/LICENSE)和上游测试，首次配置通过 CPM 获取依赖。无需初始化 Broma 子模块。符号导出与导入的联测由知识工具工程注册。

从仓库根目录执行（以下为单配置生成器）：

```sh
cmake -S 3rd/native-sdk -B builds/sdk -G Ninja
cmake --build builds/sdk
ctest --test-dir builds/sdk --output-on-failure
builds/sdk/native-sdk 3rd/native-sdk/tests/Simulation.bro 3rd/native-sdk/tests/Bindings.bro
builds/sdk/native-sdk --lookup 'Simulation::Update(float)' 3rd/native-sdk/tests/Simulation.bro 3rd/native-sdk/tests/Bindings.bro
```

输入文件独立解析，按作用域、名称、规范参数、变参和成员 `const` 合并。用报告里的完整键查询重载；不含参数的名称只有在唯一时才可用。将 `3rd/native-sdk/tests/Conflict.bro` 加入上述输入可查看冲突的来源位置。未绑定是合法状态，解析失败、查询歧义或任意声明冲突返回非零。

## 独立绑定文件

```sh
builds/sdk/native-sdk 3rd/native-sdk/tests/Simulation.bro --bind win 3rd/native-sdk/tests/Simulation.win.bro
```

`--bind 平台 文件` 可以重复。平台为 `win`、`linux`、`imac`、`m1`、`ios`、`android32` 或 `android64`。文件只放规则，普通声明由内置 Broma 解析。函数规则须指定完整参数列表和成员 `const`，数据规则直接使用名字。同一符号同一平台只能有一条规则，不能覆盖原声明中的显式地址或 inline 标记。

```cpp
bind Simulation::Update(float) = sig("48 89 5C 24 ?? 57").offset(-0x3E).where(VerifyUpdate);
bind Simulation::IsPaused() const = resolve(sim::FindPaused);
bind Simulation::Inspect(const Entity*) = sig("E8 ?? ?? ?? ??").map(FindEntry);
```

`sig` 接受空格分隔的两位十六进制字节或 `??`；`resolve` 指定无需特征码的候选提供者；`symbol("...")` 指定游戏原生符号名，不改变 SDK 导入名。后续步骤按顺序保存：`offset` 是有符号 32 位十进制或十六进制偏移，`map` 转换候选，`where` 筛选候选。回调为带可选命名空间的名字，不支持内嵌 C++。

`symbol` 接受非空字符串，支持 `\"` 和 `\\`，禁止 NUL 和换行，不限定平台修饰名语法。例如 `symbol("?Update@Simulation@@QEAAXM@Z")`。宿主实现 `Callbacks::lookup_symbol(Image, std::string_view)`，只在传入镜像中查找，返回相对 `image.data()` 的字节偏移列表。宿主负责地址转换和镜像身份校验，不能直接返回进程地址。相同最终位置去重，不同位置报告歧义。

`[unbound]` 表示没有任何显式偏移、inline 标记或实现规则。存在规则不等于已找到函数。命令行默认检查语法、目标声明及冲突，不链接或执行回调，也不读取游戏进程。

`BindingRule::implementation` 区分 `Locator`（包含 `origin` 和 `steps`）、`CustomImplementation`、静态布局 `StaticFieldOffset` 和动态字段的常量规则 `Offset`。升级旧版运行时后需重新生成 `DstBindings.hpp`。

### 对象字段

在直接传给 SDK 编译器的 `.bro` 中声明字段类型：

```cpp
class Entity {
    unsigned int id;
    float position[3];
    dynamic Simulation* owner;
}
```

在平台绑定文件中提供对象起点到成员的字节偏移：

```cpp
layout Entity {
    id = 0x08;
    position = 0x10;
}
bind Entity::owner = offset(0x28);
```

`entity->id` 和 `entity->position[0]` 是真实 C++ 成员，不产生导入。普通字段没有 `layout` 时只保留元数据，不按声明顺序推断位置。每次生成只接受一个静态布局平台。生成器支持自然对齐的标量、指针、定长数组和有布局的嵌套记录，自动补空洞，并用 `offsetof`、`sizeof`、`alignof` 校验。重叠、错位、按值循环依赖会报错。生成类的大小只是已声明部分按对齐取整后的大小，不能用于分配游戏对象或推断完整对象数组的步长。按值嵌套数组必须提供完整元素布局。

`entity->owner()` 返回 `Simulation*&`，常量对象返回 `Simulation* const&`。`dynamic` 字段没有实例存储，只在使用时导入一个只读 `unsigned int` 偏移值。静态偏移和访问器签名进入契约摘要；动态偏移值或定位规则改变不改变摘要。未绑定的动态字段不会从镜像 RVA 数据库补全。

### 完整值类型与枚举

普通 `class` 是非拥有视图，即使提供了字段偏移或手写 C++ 定义也不开放按值调用。`complete class` 表示作者确认类型具备完整的对象布局和原生调用语义，允许按值传参和返回。`value` 额外要求平凡聚合类型。

```cpp
// 声明文件
complete class cHashedString {
    unsigned int hash;
}
class TagSet {
    bool ContainsTag(cHashedString) const;
}

// 平台绑定文件
layout cHashedString { size = 4; align = 4; hash = 0; }
bind TagSet::ContainsTag(cHashedString) const = symbol("_ZNK6TagSet11ContainsTagE13cHashedString");
```

`complete` 不强制间接传参。SDK 生成完整类时按声明顺序保留实例字段，不补填充、不删除隐式特殊成员；`layout` 仅生成断言。上述声明单独生成的是平凡类型。如果目标有非平凡拷贝语义，需要提供对应的 C++ 定义。例如 Android 测试夹具在 `CPP_DECLARATIONS` 中提供：

```cpp
struct cHashedString {
    unsigned hash;
    cHashedString(const cHashedString& other) : hash(other.hash) {}
};
```

此例仅模拟非平凡拷贝，不证明游戏的真实生命周期。由目标编译器决定是否传递临时对象地址。`complete` 不保证某个构造函数可用，也不提供实现。生成的完整类保留 `.bro` 声明的构造、析构函数，可按下文绑定原生入口。本地实现或虚派发需要 `CPP_DECLARATIONS` 提供匹配的完整定义。

平凡聚合类型示例：

```cpp
value Colour {
    float r;
    float g;
    float b;
    float a;
}

enum class Mode : uint8_t { Normal = 0, Highlight = 1 }
enum class UnknownMode : int;

class Simulation {
    Colour Tint(Colour, Mode);
}
```

消费者可直接写 `auto result = sim->Tint({1.f, 0.f, 0.f, 1.f}, dst::Mode::Highlight);`。生成器保留字段顺序，生成自然布局的 C++ 聚合类型，不插入人工填充。参数传递和返回方式由目标编译器决定。支持已知标量、指针、函数指针别名、枚举、定长数组和嵌套值类型；拒绝按值循环、引用成员、未知的按值成员和非平凡对象。不支持继承、动态字段、特殊对齐或打包布局。枚举必须指定整数底层类型，枚举项使用显式十进制或十六进制整数；只知道底层类型时可省略枚举体。

平台文件可选提供任意已知约束：

```cpp
layout Colour {
    size = 16;
    align = 4;
    a = 12;
}
bind Simulation::Tint(Colour, Mode) = symbol("tint");
```

`size`、`align` 和字段偏移只生成编译期断言，不改变 `value` 布局。同名实际字段优先解释为字段偏移。普通视图的静态布局若按值内嵌 `Colour`，需同时提供它的 `size` 和 `align`，以便计算视图填充。值类型之间的嵌套没有此要求。

生成头检查标准布局、聚合性、平凡性和可平凡复制。使用 `--target` 时由 Clang 在生成期间验证，否则在编译生成头时验证。断言只验证已声明的事实，无法发现未声明的游戏字段或生命周期行为。参见[声明](tests/Values.bro)、[布局约束](tests/Values.win.bro)和 [ARM64 消费者](../../sdk-android/tests/DataConsumer.cpp)。

### 非虚继承

```cpp
// 声明文件
class Object { int id; }
class Entity : Object {}
class Listener { dynamic int count; }
class Player : Entity, Listener { int level; }
```

```cpp
// 平台绑定文件
layout Object { size = 0x10; align = 8; id = 0x08; }
layout Entity { size = 0x20; align = 8; }
layout Listener { size = 0x10; align = 8; }
layout Player { base(Listener) = 0x20; level = 0x30; }
bind Listener::count = offset(0x08);
```

生成 C++ 公有非虚继承。`player->id`、`player->level` 直接访问成员，`Listener* listener = player;` 由编译器调整指针。`player->count()` 的偏移相对声明它的 `Listener` 子对象，所以上例访问 `Player + 0x28`。继承不会复制基类导入。

`size` 和 `align` 描述对象占用的空间，不授予构造、复制或按值调用权限。普通 `class` 可以只描述部分字段；若声明尺寸，两项必须同时提供，生成器按指定对齐补齐存储。即使没有已知字段，也可以像 `Listener` 一样只指定尺寸。尺寸必须覆盖全部已知字段和基类，且为对齐的整数倍。

自动生成的普通视图要求每个直接基类（含单继承和首个基类）和按值嵌入的记录都有明确的 `size`、`align`。仅有字段偏移、下一基类的起点或一个 C++ 视图的 `sizeof` 都不能代替这些信息。上例中 `Player` 仍是局部视图，若继续派生或嵌入它，需先补齐其尺寸。指针和引用不需要目标类型的尺寸。`complete class` 只能继承同样声明为 `complete class` 的基类，由目标编译器布局，指定的尺寸和偏移只用作断言。

单继承和多继承的首个基类固定在零偏移。其他直接基类按声明顺序逐个指定 `base(名称)`，相对派生对象起点计字节，不能从基类已知前缀猜测。生成器用私有填充基类补齐间隙，并在编译期验证实际指针转换、字段位置及大小。基类顺序与偏移属于静态 ABI。带平台限定的基类按本次静态布局平台筛选。暂不支持虚继承、基类尾填充复用或运行时改变基类位置；虚表仍需独立声明。

除 `offset(n)` 外，可以使用 `resolve(FindOffset)` 或 `sig("...").map(ExtractOffset)`（特征码须为有效字节串）。独立解析器或最后一次 `map` 返回对象偏移，中间步骤仍受镜像边界约束。偏移允许为零，须非负、满足字段对齐且字段范围不超过 `INT32_MAX`；对象实际大小由契约发布者确认。原生后端需支持 `Data` 和 `FieldOffset`，将数据槽绑定到链接计划中 `FieldTarget::offset` 的地址，有效期到运行时关闭。参见 [ARM64 消费者](../../sdk-android/tests/DataConsumer.cpp)。

### 命名空间、嵌套类型和运算符

在[声明文件](tests/Scopes.bro)里显式区分命名空间和类。`struct T;` 声明类内不透明类型，只能经指针或引用传递。已知完整布局时改用 `value`。

```cpp
namespace RakNet {
    class RakString {
        RakString& operator=(const RakString&);
        bool operator==(const RakString&) const;
    }
}
class QueryPred {
    bool operator()(cEntity*) const;
}
class ShaderConstantSet {
    struct DataVecInfo;
    value ColourInfo { float r; float g; }
    void SetData(DataVecInfo&);
    ColourInfo GetColour() const;
}
```

类型名从当前类向外层作用域查找。独立绑定文件使用完整限定名，`operator()` 后的第二对括号才是参数列表：

```cpp
bind RakNet::RakString::operator=(const RakNet::RakString&) = symbol("assign");
bind QueryPred::operator()(cEntity*) const = symbol("predicate");
bind ShaderConstantSet::SetData(ShaderConstantSet::DataVecInfo&) = resolve(FindSetData);
layout ShaderConstantSet::ColourInfo { size = 8; g = 4; }
```

支持符号形式的成员运算符，例如 `operator[]`、`operator==` 和 `operator()`。显式绑定复制赋值不开放构造、复制构造或析构。暂不支持转换运算符、ADL、模板推导或命名空间内的 `vtable` 声明。

### 模板实例与静态成员

声明具体实例即可，不需要写主模板或前置声明：

```cpp
class Lunar<AnimStateLuaProxy> {
    static int thunk(lua_State*);
}
class AnimStateLuaProxy {
    static const char* className;
}
class cSpatialHash<cEntity> {
    void RemoveItem(cEntity*);
}
```

```cpp
bind Lunar<AnimStateLuaProxy>::thunk(lua_State*) = symbol("thunk_export");
bind AnimStateLuaProxy::className = symbol("name_export");
```

DSL 将模板实参作为名字的一部分。声明和绑定使用同一套分隔符规则，IR 不推导参数类型、不求值，也不合并 `3` 和 `(unsigned char)3`。`static` 数据成员按类作用域的全局变量导入，不参与实例布局。

C++ 后端默认按固定数量的类型参数生成主模板。遇到非类型参数或复杂依赖时，用 `--cpp-declarations Declarations.hpp`（CMake：`native_sdk_bindings(... CPP_DECLARATIONS Declarations.hpp ...)`）补充 C++ 声明。片段插入 SDK 命名空间内，位于自动前置声明和枚举之后、DSL 别名及具体特化之前，不要重复包裹 SDK 命名空间。

指定 `--target` 时，Clang 按限定名索引片段中有效的类型和模板声明。已提供的名字不再推断前置声明，其余名字照常生成。手写主模板的实参视为不透明，需自行声明仅在其中出现的依赖。最终完整头文件必须通过严格编译；手写类型不能代替 `.bro` 的按值 ABI 信息。未指定 `--target` 时不建立索引，提供片段就需要手写全部主模板，普通类前置声明仍自动生成。仅查询或绑定 IR 不需要该文件。

例如指定目标时，`Declarations.hpp` 只需声明非类型参数的主模板，`Variable` 和 `VariableVTable` 由后端生成：

```cpp
template<unsigned char> class Partial;
template<unsigned char> class PartialVTable;
```

对应 `.bro`：

```cpp
class Partial<(unsigned char)3> {
    static const char* className;
    ~Partial();
}
vtable Partial<(unsigned char)3>;
vtable Variable<bool> {
    [7] int set_local(lua_State*);
    [8] int set(lua_State*);
}
```

绑定沿用同一个模板实例名，例如 `bind Partial<(unsigned char)3>::~Partial() [D0] as Partial3_D0 = symbol("delete3");`。
`Variable<bool>::vtable` 的类型是 `VariableVTable<bool>`。槽号相对地址点计算；Android arm64 上直接绑定主表 `symbol()` 时，后端已跳过 16 字节表头，第 7 槽距地址点 `0x38`，距原始符号 `0x48`。

### 函数模板实例

`.bro` 只声明游戏已有的具体实例，不做模板推导。消费者可以复用手写的原生模板声明，也可使用普通函数别名。两种方式都直接导入，不生成转发函数。

```cpp
// 声明文件
class cEntityManager {
    RoadManagerComponent* GetComponent<RoadManagerComponent>();
}
class cSpatialHash<cEntity> {
    void ApplyPred<QueryPred>(float, QueryPred&) const;
}
float operator*<float>(float, float);

// 平台绑定文件
bind cEntityManager::GetComponent<RoadManagerComponent>() = symbol("_ZN14cEntityManager12GetComponentI20RoadManagerComponentEEPT_v");
bind cSpatialHash<cEntity>::ApplyPred<QueryPred>(float, QueryPred&) const = symbol("apply_float");
bind operator*<float>(float, float) as Multiply = symbol("multiply");

// 未提供主模板时的消费者
auto* road = manager->GetComponent_RoadManagerComponent();
hash->ApplyPred_QueryPred(fixture::Multiply(1.f, 2.f), pred);
```

指定 `--target` 时，如果只缺成员函数主模板，使用 `--cpp-members cEntityManager EntityManager.inc`，无需手写整个类：

```cpp
// EntityManager.inc，直接插入生成类的 public 区域
template<class T> T* GetComponent();
```

```cmake
native_sdk_bindings(GameSDK PLATFORM android64 TRIPLE aarch64-linux-android21
    DECLARATIONS Game.bro BINDINGS Game.android64.bro
    CPP_MEMBERS cEntityManager EntityManager.inc)
```

`CPP_MEMBERS` 接受多组「限定类名 文件」；命令行可重复传入 `--cpp-members`，每个类只能指定一次。片段写在生成类型的公开区域，不写类外壳。SDK 为同名且未指定 `as` 的具体实例生成显式特化声明，由目标编译器校验签名。消费者直接调用 `manager->GetComponent<RoadManagerComponent>()`。未匹配主模板的实例仍使用别名。

片段还可提供静态成员、本地非虚函数和成员函数模板。不要添加实例字段或虚函数；只有 `complete class` 可以在片段中提供构造和析构。用于导入的成员模板在片段中只写声明，不提供同名模板的本地实现。

例如，`.bro` 只描述 `value` 的实例布局：

```cpp
namespace KleiMath {
    value Vector2<float> { float x; float y; }
}
```

使用 `CPP_MEMBERS "KleiMath::Vector2<float>" Vector2.inc` 补充[本地常量与方法](../../sdk-android/tests/Vector2.inc)：

```cpp
static const Vector2<float> Zero = {0.f, 0.f};
static constexpr int Dimensions = 2;
constexpr float LengthSquared() const { return x * x + y * y; }
```

类内的自身类型尚不完整。对 `static const 自身类型 名称 = {...};`，生成器保留类内声明，将初始化器移到类型完整后的 `inline const` 定义。`Zero` 只写一次，不需要 `bind`，不产生 SDK 导入，也不保证与游戏中的同名对象地址相同。`Zero` 不是 `constexpr`；普通 `static constexpr` 标量仍原样保留。

如果要自行控制整个类，可以在 `CPP_DECLARATIONS` 中提供完整类定义和显式特化。两种方式可以用于不同类，但同一个类只能由一方定义：

```cpp
class RoadManagerComponent;
class cEntityManager {
public:
    template<class T> T* GetComponent();
};
template<> RoadManagerComponent* cEntityManager::GetComponent<RoadManagerComponent>();

class cEntity;
template<class Entity> class cSpatialHash {
public:
    template<class P> void ApplyPred(float, P&) const;
};
```

此时消费者直接使用原生模板名：

```cpp
auto* road = manager->GetComponent<fixture::RoadManagerComponent>();
hash->ApplyPred<fixture::QueryPred>(1.f, pred);
```

后端复用已有 `GetComponent` 特化，只为缺失的 `ApplyPred` 实例补出显式特化声明。自由函数模板也可按同样方式提供主模板。Clang 在临时翻译单元中用契约指定的指针类型选择重载，提取消费者修饰名；临时检查代码不写入发布头。

只有前置声明时，SDK 仍会生成类定义。手写完整类或类模板定义后，所有需要导入的成员都必须在类内可见，不能有本地实现或依赖虚派发。缺失或类型冲突会停止生成，不自动改名。

对手写类，`.bro` 的 `layout` 是局部约束。生成器不补字段或填充，而是由目标编译器校验已指定偏移的公开实例字段（包括类型、数组长度和偏移）及公开基类子对象的偏移。允许手写类包含额外成员。例如 `layout Manager { id = 4; }` 配合 `.bro` 中的 `int id;` 可以匹配 `struct Manager { int prefix, id, extra; };`。如果自动生成的普通视图需要以手写类作为基类或按值嵌入它，应提供 `size` 和 `align` 以计算填充，不必为此标记 `complete class`。手写类暂不支持 SDK 生成的动态字段和嵌套类型。

未提供主模板且类由 SDK 生成时，简单实例默认用 `函数名_实参`，复杂实参和运算符使用 `sdk_fn_` 加规范化实例名的十六进制编码。可在 `=` 前用 `as 名字` 指定消费者名称；手写类必须自行声明这个别名成员。同一逻辑键在不同平台的显式别名必须一致。重载按参数和成员 `const` 区分，不能只靠返回值区分。绑定键及 `Adapter` 始终使用原始实例名，`symbol()` 指定游戏入口。

模板实例不会绕过按值类型检查。例如 `ApplyPred<QueryPred>(KleiMath::Vector2<float>, float, QueryPred&) const` 可以解析并绑定，但缺少已验证的值类型或需要间接传参时，不能直接按普通值生成调用。见 [IR 用例](tests/FunctionInstances.bro) 和 [Android 消费者](../../sdk-android/tests/DataConsumer.cpp)。

### 类型别名与函数指针

```cpp
// 声明文件
using EntityId = unsigned int;
using lua_CFunction = int (*)(lua_State*);
void lua_pushcclosure(lua_State*, lua_CFunction, int);

// 平台绑定文件
bind lua_pushcclosure(lua_State*, lua_CFunction, int) = symbol("lua_pushcclosure");
```

使用顶层 `using` 为回调命名，声明和绑定键中使用相同的别名。可跨文件引用，生成器按依赖顺序输出，循环引用会报错。别名自身没有地址，不接受 `bind`，不产生导入。`lua_CFunction` 是函数指针类型，接收它的函数仍是普通函数；回调的返回值和参数仍须通过按值类型检查。支持默认调用约定，不支持直接在形参中写匿名函数指针或指定其他调用约定。

### 仅地址导入

只知道符号身份时，不必虚构类、函数原型或数据类型：

```cpp
// 声明文件
address function Lunar<OtherProxy>::thunk as OtherThunk;
address data OtherProxy::className;

// 平台绑定文件
bind Lunar<OtherProxy>::thunk = symbol("other_thunk");
bind OtherProxy::className = symbol("other_name");
```

```cpp
const void* code = dst::address_of(dst::symbols::OtherThunk);
const void* storage = dst::address_of(dst::symbols::className);
```

`as` 只改变消费者名称，默认取最后一个标识符，重名必须显式区分。绑定键不带参数列表。两个导入都是不完整类型的引用目标，仅实际取址时产生数据槽依赖。函数地址检查可执行范围及指令对齐，不校验调用 ABI；数据地址只保证起始字节可读，不解引用。仅接受原生目标，不支持 `custom()` 或编译型 Provider 替代。参见 [ARM64 混合消费者](../../sdk-android/tests/DataConsumer.cpp)。

### 构造与析构入口

类只声明一次原型。在平台绑定文件中用 `[变体]` 指定需要导入的 ABI 入口。`complete class` 默认使用原生函数导入，需要 `--target`：

```cpp
complete class Hash {
    unsigned int hash;
    Hash(const char*);
    Hash(const Hash&);
    ~Hash();
}

// Android 绑定文件
bind Hash::Hash(const char*) [C1] = symbol("hash_init");
bind Hash::Hash(const Hash&) [C1] = symbol("hash_copy");
bind Hash::~Hash() [D1] = symbol("hash_destroy");
```

生成器从目标 Clang 获取消费者修饰名，按完整参数类型区分重载。Loader 只绑定插件实际引用的函数，不负责构造、析构或变体选择。每个外部调用都需要对应入口；本地定义的特殊成员不应再绑定。MSVC 原生导入支持 `ctor` 和 `dtor`；Itanium 仅接受目标编译器为该声明提供的变体。

普通 `class` 的入口仅用于取地址。`complete class` 显式写 `as` 也选择此模式，不满足同一入口的原生调用：

```cpp
// 声明文件
class Simulation {
    Simulation(int);
    virtual ~Simulation();
}

// Android 绑定文件
bind Simulation::Simulation(int) [C1] as CreateSimulation = symbol("create");
bind Simulation::~Simulation() [D0] = symbol("delete_sim");
bind Simulation::~Simulation() [D1] = symbol("destroy_sim");
bind Simulation::~Simulation() [D2] = resolve(FindBaseDestructor);
```

```cpp
const void* ctor = dst::address_of(dst::symbols::CreateSimulation);
const void* dtor = dst::address_of(dst::symbols::Simulation_D1);
```

可选入口由 [CppAbi.hpp](compiler/CppAbi.hpp) 定义，名称是 SDK 的选择器，不自动生成或查找游戏修饰名：

| 目标 | 构造 | 析构 |
| --- | --- | --- |
| Itanium | `C1`、`C2` | `D0`、`D1`、`D2` |
| MSVC | `ctor` | `dtor`、`scalar_deleting`、`vector_deleting` |

地址入口默认名为 `类名_变体`，重载冲突或类名含模板参数时使用 `as` 指定唯一标识符。`--lookup 'Simulation::~Simulation()'` 列出入口；`--lookup 'Simulation::~Simulation()[D1]'` 查询单个入口。每个入口使用独立定位器，允许多个入口指向同一地址。不接受 `custom()`，不根据虚表推断入口。

入口和别名属于 SDK 契约，单独更换定位规则不改变契约。消费者只依赖实际引用的入口，缺失必需入口的定位规则时拒绝加载，不尝试其他变体。参见 [Android 绑定夹具](../../sdk-android/tests/Data.android64.bro)。

Android ELF 后端要求地址导入使用 GOT `GLOB_DAT`。静态地址数组或编译器将 `switch` 优化成的地址表可能产生 `R_AARCH64_ABS64`，此类模块会被拒绝。参见[独立取址示例](../../sdk-android/tests/DataConsumer.cpp)。

### 数据符号与虚表

在直接传给 SDK 编译器的[声明文件](tests/product/Data.bro)中，可以混写普通 Broma 声明和以下顶层声明：

```cpp
global Simulation* current;
global float scales[3];
vtable Simulation {
    [2] bool Enabled() const;
    [5] void Update(float);
}
vtable Opaque;
```

[平台规则](tests/product/Data.win.bro)定位变量的存储地址，不读取变量内容。`global Simulation* current` 定位的是 `&current`，不是 `current` 指向的实例。虚表同样是 `Kind::Global`，不引入新的定位器，不接受 `custom()`。

```cpp
bind current = symbol("current_object");
bind scales = resolve(FindScales);
bind Simulation::vtable = symbol("_ZTV10Simulation");
bind Opaque::vtable = sig("AB CD").map(FindTable);
```

槽位从虚表地址点（对象 vptr 保存的地址）起从零编号。`&Simulation::vtable` 的类型是 `SimulationVTable*`，`Enabled` 的类型是 `bool (*)(Simulation const*)`。槽名必须唯一，`unknown_` 前缀留给空洞，`sdk_destructor` 留给析构入口。只生成到最后一个已声明槽位，不能据此推断整张表的长度。`vtable Opaque;` 只提供不完整表类型和地址。两种写法都不要求先声明类，不改变类实例布局，也不生成动态分派。

### 虚表布局与子对象

```cpp
vtable Input {
    [2] void Start();
}
vtable Listener {
    [1] bool Ready() const;
}
vtable Console : Input {
    [4] void Main();
}
vtable Console as Listener : Listener;
```

每个 `vtable` 同时声明表类型和可独立绑定的全局数据符号。仅引用类型或复用布局不会产生消费者导入。`:` 显式复用指定主表的槽位布局，不继承其地址；允许跨文件、逆序声明和多层复用。同槽重述必须保持名称、返回值、参数和 `const` 一致。不存在的父表、不透明父表、循环引用及合并后重名都会报错。`--lookup Console::vtable` 可查看合并后的逻辑槽位。

`as` 指定入口接收的子对象类型。`ConsoleVTable::Start` 接收 `Console*`，`ConsoleVTable_as_Listener::Ready` 接收 `Listener const*`。`as` 不会自动复用布局、查找 `vptr` 或调整 `this`。只知道部分槽位时可独立写 `vtable Console as Listener { [17] void Notify(); }`，无需提供其他基类或表。子对象身份由发布者指定，不从 C++ 继承顺序推断。主表与次表分别定位，仍使用普通数据规则：

```cpp
bind Console::vtable = resolve(ConsoleTable);
bind Console::vtable_as_Listener = resolve(ConsoleListenerTable);
```

### 析构槽与 ABI

```cpp
vtable Input {
    [0] void Before();
    [1] ~Input();
    [2] void After();
}
```

`[n]` 是逻辑序号，空洞按单个指针计。只有显式的 `~Input()` 才触发 ABI 展开。先合并继承布局，再由 [VTableBackend](compiler/VTableBackend.cpp) 把析构槽展开为不可直接调用的 `void* sdk_destructor[N]`：Itanium 使用两个入口（complete、deleting），MSVC 使用一个 deleting 入口。上例 `After` 的物理序号分别为 3 和 2。派生表可省略继承的析构槽或在原位重述 `~Derived()`。不标析构时保持原始物理编号，不从 `class` 或未知空洞猜测。其他 ABI 差异（例如重载重排、协变返回产生的额外槽）仍需按目标核对。

有析构声明时须提供可识别的 `--target`，或在无目标三元组时使用单一 `--bind` 平台（`win` 默认 MSVC）。

### 虚表地址点

`vtable` 的裸 `symbol()` 表示 ABI 符号地址。常规 Itanium 主表跳过 offset-to-top 和 RTTI 两个指针宽度的前缀，32 位加 8、64 位加 16。MSVC 的虚表符号已指向地址点，不加偏移。生成的 `DstBindings.hpp` 只含普通定位步骤，运行时不读取 RTTI。普通 `global` 和函数即使用同名符号也不转换。

```cpp
bind Console::vtable = symbol("_ZTV7Console");                       // 常规主表
bind Input::vtable = symbol("exported_address_point").as_address_point();
bind Listener::vtable = sig("AB CD").map(FindSymbol).address_point();
bind Console::vtable_as_Listener = resolve(FindListenerAddressPoint);
```

`sig()`、`resolve()`、含 `.map()` 或 `.offset()` 的结果默认已是地址点，已有手写偏移不会重复调整。`.where()` 只筛选候选，在自动转换之前执行。末尾 `.address_point()` 请求从 ABI 符号转换，`.as_address_point()` 声明无需调整；二者只用于虚表。Itanium 次表不能从主表符号推算，须给出具体偏移、映射或地址点。虚继承等额外前缀无法靠符号名识别，发布者必须明确提供实际偏移或解析器，不能使用常规主表默认值。

`NativeImage::readable` 必须覆盖整个已声明的数据范围，地址要满足对齐要求；不透明表只检查地址可读且按指针对齐。可读不保证可写。平台必须额外声明 `BindingCapability::Data` 才能链接数据导入，ELF 后端通过 `GLOB_DAT` 绑定原生数据地址。Windows 消费者使用 `dllimport` 和 `.def` 的 `DATA` 条目，提供数据定义的翻译单元在包含头文件前定义 `NATIVE_SDK_DEFINE_DATA`。

`build_model` 接受多个前端提交的 `Declaration`，保留原始来源，并以规范拼写索引类型。别名以 `Kind::Alias` 记录，签名保留使用处的别名拼写。未解析类型名不推断布局。暂不处理虚继承、平台字段范围、属性或独立内联代码块。查询键不依赖声明顺序，但不等于能跨重命名的持久 ID。

## 生成 C++20 头文件

```sh
builds/sdk/native-sdk --emit-cpp builds/sdk/demo 3rd/native-sdk/tests/Simulation.bro --bind win 3rd/native-sdk/tests/Simulation.win.bro
```

`--emit-cpp` 对整个模型生成三个头文件，不能和 `--lookup` 同用。声明冲突会阻止生成。每个目标请选择独立输出目录；重新生成会覆盖生成器标记的同名文件。

- `DstSdk.hpp` 声明 `dst` 命名空间下的类、具体模板实例、值类型、枚举、类型别名和函数。简单的未知指针或引用类型会自动前置声明。未验证的游戏对象按值传递和带命名空间的自定义类型暂不支持。
- `DstImports.hpp` 是给加载器使用的契约目录，`native_sdk::generated::imports` 包含规范键与公开链接名，不依赖运行时。目录列出全部函数声明，不代表每个函数都有实现或被插件引用。
- `DstBindings.hpp` 引用同目录的 `DstSdk.hpp` 和 [BindingRuntime.hpp](runtime/BindingRuntime.hpp)，通过 `native_sdk::generated::symbols()` 按规范键查询签名、原版 Broma 数字绑定和各平台的 `BindingRule`。规则保留文件名和行号，不嵌入本机目录。使用生成物只需链接 `native_sdk_runtime`，解析 `.bro` 才需要 `native_sdk_ir`。

```cpp
#include "DstSdk.hpp"
#include "DstBindings.hpp"
#include "Resolution.hpp"

auto locate_update(native_sdk::Image bytes, const native_sdk::Callbacks& callbacks) {
    const auto& entry = native_sdk::generated::symbols().at("Simulation::Update(float)");
    return native_sdk::resolve(entry.rules.at("win"), bytes, callbacks);
}
```

类是不可构造、复制或销毁的接口视图。显式布局生成成员，动态字段生成内联访问器；其余字段、构造与析构原型及虚函数标记仅保存在元数据中。不生成游戏方法转发桩。只有独立的 `vtable` 声明才生成表类型。参见 [编译与运行测试](tests/GeneratedConsumer.cpp)。

## 实验性直接导入

插件和提供库使用同一目标 ABI 和同一份 `DstSdk.hpp`。插件链接提供库，无需链接 `native_sdk_runtime` 或包含 `DstBindings.hpp`。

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
native-sdk --emit-cpp out/win --target x86_64-pc-windows-msvc 3rd/native-sdk/tests/Simulation.bro 3rd/native-sdk/tests/Codegen.bro
native-sdk --emit-cpp out/linux --target x86_64-unknown-linux-gnu 3rd/native-sdk/tests/Simulation.bro 3rd/native-sdk/tests/Codegen.bro
native-sdk --emit-cpp out/mac --target x86_64-apple-darwin 3rd/native-sdk/tests/Simulation.bro 3rd/native-sdk/tests/Codegen.bro
```

`--target` 不选择定位规则，仍通过 `--bind` 指定。生成头使用 `namespace dst { inline namespace sdk_v1 { ... } }`，不需要汇编标签或导入宏。提供库定义自由函数时用 `int dst::Add(...)` 等限定名，避免在外层 `namespace dst` 中声明另一个函数。`sdk_v1` 表示 SDK ABI 版本，不随游戏版本变动；破坏兼容性的声明变更需要显式升级版本。

[ClangTarget](compiler/ClangTarget.cpp) 按生成头中函数名的字节位置查询 libclang 的声明和修饰名。`DstImports.hpp` 记录 `target_triple` 和规范键映射，`DstBindings.hpp` 使用同一组名字。依赖标准库的声明需要 libclang 能找到目标头文件，无法解析时停止生成。相同名字不能证明调用约定、标准库 ABI 或对象布局兼容；目标三元组是生成记录，不是运行时兼容性检查。

`analyze_cpp(triple, header, filename)` 是独立的容错分析接口。`header` 为内存中的 C++ 源码，`filename` 默认为 `DstSdk.hpp`。返回值按限定名索引主文件中的具名声明，保留前置声明、定义和重载的各次出现。诊断包含位置、范围、附注和 FixIt；偏移按字节计，范围左闭右开。源码错误通过 `has_errors()` 检查，无法创建翻译单元时抛出异常。恢复结果可能不完整，`invalid == false` 也不代表 ABI 已验证。分析器不修改 IR、不应用修复、不替代正式生成时的严格检查。见[分析测试](tests/ClangAnalysisTest.cpp)。

LLVM 安装包含 `llvm-nm` 时，`sdk-native-*` 将 [NativeProbe](tests/NativeProbe.cpp) 交叉编译为 Windows COFF 和 Linux ELF 目标文件，比对九个游戏契约符号与一个 Loader 查询符号。该测试不运行 Windows/Linux 插件，也不代表已用 `cl.exe` 验证。

### Windows x64 导入库

上面的 `--target x86_64-pc-windows-msvc` 还会从同一批修饰名生成 `DstSDK.def`。用 `llvm-dlltool` 打包，无需先构建提供库：

```sh
cmake -DINPUT=out/win -DPREFIX=out/DstSDK -P 3rd/native-sdk/cmake/PackageWindows.cmake
```

工具不在 PATH 时追加 `-DDLLTOOL=/path/to/llvm-dlltool`（放在 `-P` 之前）。将生成的 `out/DstSDK` 加入插件工程的 `CMAKE_PREFIX_PATH`：

```cmake
find_package(DstSDK CONFIG REQUIRED)
target_link_libraries(MyPlugin PRIVATE DstSDK::SDK)
```

使用同一次生成的头文件和 `.def`，打包到空目录并完整分发。契约摘要覆盖公开头和导入目录头，不校验 `.def` 与它们是否一致。包内有 `include/` 下的 `DstSdk.hpp` 和 `NativeModule.hpp`、`lib/windows-x64/` 下的 `DstSDK.lib` 和 `DstSDK.def`、`cmake/` 下的 `DstSDKConfig.cmake`、`DstSDKModule.cmake`、`DstSDKContract.cpp` 和 `NativeModule.cpp`。普通插件只链接 `DstSDK::SDK`，不需要 `llvm-nm`、实现模块或其导入库。`.lib` 描述逻辑契约，**不提供运行时实现**。开发包不分发 `DstSDK.dll`；仅靠系统加载器仍会按此文件名查找依赖。

Ninja 和 LLVM 工具齐全时，`sdk-windows-package` 使用 `clang-cl`、`lld-link` 构建两个独立 PE 测试插件，`llvm-readobj` 检查提供库名和按需导入的 3 / 10 个名字。启用 Gum 时再用 `native-sdk-pe-reader` 核对名字；若 Gum 与 libclang 宿主架构不同，可在编译器构建中指定 `-DDST_SDK_PE_READER=/path/to/native-sdk-pe-reader`。该测试不执行 PE 文件。

### 第三方 C++ 契约

启用 `DST_SDK_CLANG_ROOT` 后，可直接用单个普通 C++20 头文件发布独立 SDK，不需要 `.bro` 输入。例如 [profiler.hpp](tests/extension/profiler.hpp) 声明 `namespace profiler` 下的两个 `Begin` 重载和返回 `Sample` 的 `End`：

```sh
native-sdk --extension profiler 3rd/native-sdk/tests/extension/profiler.hpp \
    --target x86_64-pc-windows-msvc --emit-cpp out/profiler
cmake -DINPUT=out/profiler -DEXTENSION=profiler -DPREFIX=out/package \
    -P 3rd/native-sdk/cmake/PackageWindows.cmake
```

首版用顶层命名空间作为契约 ID。头文件须自包含且不引入其他文件；支持外部自由函数声明、重载、数据记录、纯虚接口、枚举和类型别名。不单独导出接口方法，不支持模板、内联函数实现、变参或全局变量。公开头保留原始声明，不通过 Broma 重建 C++ 类型。目标编译器负责生成链接名；不同 ABI 必须分别生成。头文件和 `profilerImports.hpp` 共同决定契约摘要，`profilerBindings.hpp` 提供宿主使用的 `native_sdk::generated::profiler::symbols()`，不生成游戏适配器。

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
#include "DstSymbolNames.hpp"

native_sdk::host::ContractCatalog catalog{native_sdk::PluginFormat::Pe, native_sdk::ModuleArch::X64};
catalog.add("DstSDK", engine_digest, native_sdk::generated::symbols(), native_sdk::dst_sdk_import);
catalog.add("profiler", profiler_digest, native_sdk::generated::profiler::symbols());
auto scan = native_sdk::host::discover_modules(paths, backend.inspect, &catalog.symbols);
auto inputs = native_sdk::host::prepare_modules(scan.modules, catalog.target, roots, authorize);
auto admitted = native_sdk::host::plan_available_modules(catalog.table, inputs, "win", image);
```

框架不预留基础契约。`discover_modules` 必须传入目录，所有契约 ID 和链接名均按目录精确验证。`add` 的第四个参数是可选的保留名称识别函数；使用版本化命名空间的产品应提供它。读取器通过 `symbols.recognizes(name)` 保留未知版本供框架拒绝，识别函数不能授予符号归属。无目录的 `discover_module(path)` 仅用于 DST 离线诊断，不能作为加载依据。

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
    if (auto *p = native_sdk::query<profiler::IProfiler>())
        p->Begin(42);
}
```

`available<T>()` 不加载，`find<T>()` 只访问已就绪模块，`query<T>()` 可以启动依赖。三者调用基础 SDK 的 `native_sdk::LookupService`，由 Loader 校验完整扩展契约摘要，再按接口类型定位访问函数，使用与强导入相同的选择策略。其他无关导出不必存在。`ModuleOperations::accessor` 负责校验所选模块和目标导出地址；只缓存函数地址，不缓存返回对象。访问函数允许返回空，实例由 Provider 管理，消费者不得删除。禁止跨模块抛异常。无需 RTTI、运行期注册或跨模块比较 `type_info`。

`ModuleRuntime::start()` 在宿主线程上绑定当前会话，每线程只允许一个活动会话；必须在同一线程启动、关闭和销毁。没有活动会话的线程、启动前或关闭后，查询返回空。macOS 测试通过独立消费者动态模块实际调用 Loader 导出；Windows 仅离线核对导入，尚未接入生产加载器。

### 编译期模块描述

Windows 开发包的 `DstSDK::SDK` 为最终 `MODULE` / `SHARED` 目标自动编译一次 `NativeModule.cpp`，包括 `dst_sdk_windows_module()` 生成的模块。默认 ID 为目标名，版本为 `0.0.0`。以下属性均可省略，例如让有生命周期的 Provider 按需启动：

```cmake
set_target_properties(MyPlugin PROPERTIES
    NATIVE_SDK_MODULE_ID example.profiler
    NATIVE_SDK_MODULE_VERSION 1.2.0
    NATIVE_SDK_STARTUP ON_DEMAND)
```

其他构建系统只需在一个 C++20 编译单元里包含包内的 `NativeModule.hpp` 并使用下列宏。不要与 CMake 自动生成方式叠加。

```cpp
#include <NativeModule.hpp>
NATIVE_SDK_MODULE("example.core", "1.2.0");
```

`NATIVE_SDK_MODULE` 使用 `DEFAULT`。模块自身同时导出 `NativeModuleInitialize` 和 `NativeModuleShutdown` 则参加生命周期，默认自动启动；两者都没有则只链接，默认按需加载；仅有一个则拒绝。显式策略 `ON_DEMAND` 或 `AUTOMATIC` 只改变选根，不改变是否有回调。例如 `NATIVE_SDK_DESCRIBE("example.config", "1.0.0", ON_DEMAND);`。

需要生命周期的模块在一个编译单元中定义以下入口。宏提供 C 链接名和平台导出属性，不生成模块描述，不需要 `PluginSdk.h` 或宿主 API 表。

```cpp
#include <NativeModule.hpp>

NATIVE_MODULE_INITIALIZE { // extern "C" bool NativeModuleInitialize()
    return true;
}

NATIVE_MODULE_SHUTDOWN { // extern "C" void NativeModuleShutdown()
}
```

所需能力通过 SDK 正常导入。异常不得穿过模块边界。初始化失败时模块自行清理部分创建的资源并返回 `false`，宿主不会为它调用关闭入口。离线入口名称不证明 ABI 正确；宿主仍需审核签名并在链接时核对地址来源。新 SDK 模块不得导出旧 `ds_plugin_sdk_version` 或 `ds_plugin_register_v1`；非 SDK 插件仍由原宿主处理。

从原生 `--emit-cpp` 输出单独生成描述头：`cmake -DINPUT=out/native -DOUTPUT=out/native -P 3rd/native-sdk/cmake/GenerateModule.cmake`。手动宏生成单契约描述。PE / ELF `.natsdk` 或 Mach-O `__DATA_CONST,__natsdk` 中的 v6 描述包含一个 112 字节头和至少一条 128 字节记录，记录数由段长确定，无指针或初始化回调。旧版必须重新编译。无 SDK 符号引用的显式依赖由宿主在 `prepare_modules` 之后、规划之前填入 `inputs.manifests.at(id)`，不写入模块描述。

| 字节偏移 | 内容 |
| --- | --- |
| 0–8 | ASCII `NATSDK`，格式版本 6，头长度 112、记录长度 128 各一字节 |
| 9–15 | 各一字节：契约主次版本 1、0，平台（Windows 1 / Linux 2 / macOS 3），架构（x64 1 / ARM64 2），C++ ABI（MSVC 1 / Itanium 2），保留字节 0，启动策略（按需 0 / 自动 1 / 默认 2） |
| 16–79、80–111 | 模块 ID 和版本，非空、零结尾并补零，限 ASCII 字母、数字及 `._+-`，最长分别为 63、31 字节 |
| 112 起，每条记录前 64 字节 | 唯一契约 ID（`DstSDK` 或扩展命名空间），零结尾并补零 |
| 每条记录后 64 字节 | 分别对公开头、导入表头求 SHA-256，再将两个小写十六进制结果用 `:` 拼接后求 SHA-256，存储小写十六进制 ASCII |

摘要标识生成时的整份契约，格式变化也会改变它。它不证明模块可信、实际编译参数一致或布局兼容。

### 离线模块发现

框架通过 `PlatformBackend::inspect` 获取 [ModuleInspection](common/include/ModuleTypes.hpp)，由 `discover_modules` 统一解码描述段并按路径记录失败。`native_sdk_framework` 不链接任何具体读取器。离线工具如需 Gum，显式链接 `native_sdk_gum_imports` 并传入 `native_sdk::inspect_module`。

启用 Gum 后可调用 [discover_module(path)](platform/gum/GumImports.hpp)。它从同一份文件快照计算 SHA-256，检查目标、唯一描述段、身份、契约摘要格式和生命周期入口，并返回实际 SDK 导入和候选导出。支持 AMD64 PE DLL、64 位小端 ELF 共享库和单架构 Mach-O dylib / bundle（x64 或 ARM64）。不扫描目录，不加载模块。旧的 `read_sdk_imports` 和 `inspect_windows_module` 只检查符号，不要求描述。

离线发现和 ELF 加载后端共用私有的 [GumImage](platform/gum/GumImage.hpp)，负责从文件快照打开解析器、管理 Gum 对象、计算摘要和识别 ELF 架构。离线工具由宿主初始化 Gum，独立 ELF 后端在首次检查时初始化。发现模块不等于允许绑定：重定位类型、驻留映像和槽位可写性仍由 ELF 后端检查。SDK 编译器和基础运行时不依赖 Gum。

以下是仅用于离线诊断的 [prepare_modules](framework/include/ModuleDiscovery.hpp) 示例，执行时由框架统一调用：

```cpp
auto scan = native_sdk::host::discover_modules({plugin_path, core_path}, native_sdk::inspect_module, &catalog.symbols);
std::map<std::string, native_sdk::host::ModulePolicy> policies;
policies["example.config"].startup_override = native_sdk::StartupPolicy::OnDemand;
auto inputs = native_sdk::host::prepare_modules(scan.modules, expected_contract, {}, authorize, policies);
inputs.providers.native = check_native;
inputs.available_services = {"Logger"};
// Admission diagnostics only.
auto admitted = native_sdk::host::plan_available_modules(table, inputs, platform, image);
```

`expected_contract` 来自宿主可信 SDK，包含格式、架构和按契约 ID 索引的摘要。SDK 升级要求使用该契约的模块重新编译，不按符号尝试兼容旧模块。`authorize(module)` 按文件身份返回该模块的逐符号审核回调（`decltype(native_sdk::CompiledProvider::check)`），空回调表示不列为提供库，不等于禁止其作为已启用消费者加载。发现后文件可能变化，加载时需重新核对身份。

- `scan.rejected` 按路径记录读取或描述失败。`admitted.excluded` 按 ID 记录 `Incompatible`（目标或契约不匹配）、`Rejected`（非法、重复 ID 或未知根）和 `Unsatisfied`（符号依赖未满足，包括循环）。同 ID 的冲突文件全部拒绝。
- `admitted.bindings` 只包含可用根和它们实际需要的提供库。没有可用根时为空，不调用加载器。已选提供库的依赖失败沿引用关系传播，不重新选择实现。无关根共用同一份符号选择。`admitted.link_only` 只保留最终计划中的纯实现模块。
- 直接使用 `plan_modules()` 仍是整批严格规划。宿主配置错误和异常不会被当成普通依赖缺失。准入阶段的局部排除不保证加载后的局部恢复。

`prepare_modules` 第三个参数是额外显式请求的根。宿主禁用优先于显式请求，显式请求优先于启动策略；未覆盖时使用模块默认策略。`Automatic` 和显式请求构成初始根，`OnDemand` 只在被选为符号实现或唯一服务提供方时进入计划。纯实现库即使自动加载也没有启动回调。

原生服务直接通过 SDK 导入发现，无须重复填写服务名。带生命周期的 Provider 默认要求先启动再使用其导出。只有确认全部导出均不依赖自身启动时，宿主才可设置 `ModulePolicy::sdk_exports_require_start = false`。这不会取消启动，也不会屏蔽上游依赖：例如 `client → 纯链接库 → logger` 仍要求 `logger` 先于 `client` 启动。不得在动态库构造期间调用要求就绪的接口。

显式服务依赖（如无符号引用的启动副作用）先匹配宿主已发布的 `available_services`，否则在启用且兼容的候选中按名称精确匹配。缺失或多义会排除消费者。服务提供方作为额外链接根纳入同一次符号规划。链接与 `admitted.startup_order` 分别排序；显式依赖与 SDK 就绪要求合并后成环也会拒绝。普通 SDK 函数调用不会隐式加载模块。

### 宿主执行计划

构造 `ModuleRuntime` 时，框架先通过[公共解析器](runtime/ModuleDescriptor.hpp)验证原始描述段、镜像目标、生命周期配对和符号归属，再核对完整契约摘要并生成[只读计划](framework/include/ModulePlan.hpp)。`rejected()` 按文件记录检查错误，`excluded()` 按 ID 记录准入错误。`links()` 只含物理模块，`initial()` 和 `requests()` 分别记录初始与按需激活范围。

后端须显式声明支持的绑定类型 `Native`、`Provider`、`Host`。初始或按需计划缺少所需能力或服务入口查找操作时，构造抛出 `std::invalid_argument`，整份计划不执行，不重新选择 Provider。

框架从 `backend.native` 构造原生 Provider。`bytes` 是目标镜像视图，`executable` 和 `readable` 是相对基址的半开区间；特征码扫描要求扫描范围连续可读。`callbacks` 按定位器需要提供，无符号平台无需提供 `lookup_symbol`。函数必须有唯一、位于可执行段内的最终地址，ARM64 还要求四字节对齐且指令完整。当前直接绑定排除虚函数、回调和可变参数；可选 `supports_call(Signature)` 只能进一步限制调用形式。数据符号单独检查可读范围与对齐。底层离线规划 API 仍可单独传入 `CheckProvider`。

### 按需查询

执行阶段通过 `session.plan()` 只读访问同一份计划。以下假设 `backend` 已配置，`catalog` 来自可信的 SDK：

```cpp
native_sdk::host::RuntimeOptions options;
options.platform = platform;
backend.bindings.insert(native_sdk::host::BindingCapability::Native);
backend.native.bytes = image;
backend.native.executable = {{text_begin_offset, text_end_offset}};
backend.native.callbacks = callbacks;
options.files = {plugin_path, core_path};
options.authorize = authorize;
native_sdk::host::ModuleRuntime session(catalog, std::move(options), std::move(backend));
if (!session.start()) {
    // Inspect session.failures() and session.blocked() before deciding whether to continue.
}
// On the host thread, with profilerQuery.hpp:
if (auto *profiler = native_sdk::query<profiler::IProfiler>()) {
    profiler->Begin(42);
    auto sample = profiler->End();
}
session.shutdown();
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
using namespace native_sdk;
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

`sdk-windows-package` 先在不定义任何实现模块的工程中构建消费者，再独立构建实现模块和[测试专用物理依赖](tests/windows/PhysicalFixtures.cmake)。后者用同一插件源码和测试专用导入库生成对照组 `physical_plugin.dll → dst-sdk-core.dll → DstSDK.dll`。在 Windows x64 上执行 `ctest -R sdk-windows-loader -V`，或将 `windows-package/consumer` 中的 DLL 放在同一目录，使用 64 位 Python 3.8+ 运行 `python 3rd/native-sdk/tests/windows/check_loader.py <目录>`。该测试只用系统加载器，不接入游戏或重写导入：

- 加载物理插件后核对两个依赖的路径，再交替调用嵌套插件和直接插件。期望 `42, 42, 43, 43, 44`，验证两条调用路径共享 `Inspect` 更新的计数器。
- 保持上述库已加载，再加载 `virtual_plugin.dll`。物理 `DstSDK.dll` 没有 `LocalOnly` 导出，期望 `ERROR_PROC_NOT_FOUND`（127），其他错误不算通过。

[Windows Loader CI](../../.github/workflows/sdk-windows-loader.yaml) 将 Linux 上交叉构建并检查过的同一批 DLL 交给 Windows 执行。只有执行作业通过才算完成 Windows 运行验证。

启用 Gum 后，宿主可在加载前调用 `inspect_windows_contract(plugin, provider)`。它要求两个 PE 都是 AMD64，按文件名检查 `DstSDK.dll`，拒绝该库的序号导入以及从其他 DLL 导入的 SDK 名字。`imports` 保留该库的全部具名导入，`missing_exports` 列出没有常规非零导出的名字（包括转发导出）。缺失时应停止加载；通过时仍应把全部 `imports` 交给 `plan_imports` 检查契约和宿主策略。文件名和导出覆盖不证明 DLL 可信、ABI 兼容或实际加载路径正确。

测试提供库仅实现 `Add`、`HasSimulation` 和 `Inspect`。Gum 测试分别验证三个导入全部满足、十个导入缺七个，以及同名函数来自 `Other.dll` 被拒绝。

### 兼容模式

不传 `--target` 时保留原实验方案。模拟提供库和插件都定义 `DST_SDK_DIRECT_IMPORTS` 才会使用元数据中的显式名字；不定义时普通 C++ 链接名与该目录不匹配。编码为 `dst_sdk_v1_` + `f_`（自由函数）、`s_`（静态方法）或 `m_`（实例方法）+ 十六进制编码的 `规范键 + NUL + 返回类型`。Mach-O 符号表另有前导 `_`。

`sdk-direct-imports` 用 `nm` 核对[插件](tests/ImportPlugin.cpp)实际引用的子集，并由[宿主](tests/ImportHost.cpp)以 `RTLD_NOW` 加载插件，检查[模拟库](tests/ImportProvider.cpp)导出并运行两次。实例方法只验证链接，不伪造游戏对象。系统链接器仍可生成平台符号桩，没有 SDK 通用转发层。

当前试验使用 Clang/GCC 的显式汇编符号名，测试目标面向 macOS 和 Linux。尚未生成 Windows 导入库，也未把定位结果或 `bind_custom` 注册表接入系统动态链接器。以下运行时 API 是独立的验证路径。

## 可选的 Frida Gum 导入读取器

`DST_SDK_GUM_ELF=ON` 构建 [native_sdk_elf](platform/elf/ElfBackend.hpp)。`native_sdk::elf::configure` 接收目标镜像、驻留模块查询和可选的符号查找函数。Gum 从同一份文件快照枚举节、动态符号和重定位；后端核对已映射镜像并绑定获准的可写、非 RELRO 槽。支持小端 ELF64 ARM64 / x86_64 的零加数 `JUMP_SLOT`（函数调用）和 `GLOB_DAT`（函数地址引用与数据）；Loader 只解析符号并绑定导入槽，hook 策略由插件实现。运行环境必须允许 SDK 导入在映射后、初始化前绑定，不能据此假定普通 Linux `dlopen` 能接受未解析强导入。见 [Android 接入](../../sdk-android/README.md)。

独立的 `DST_SDK_GUM_IMPORTS` 选项构建 `native_sdk_gum_imports`，使用 Gum 的文件 API，在加载之前读取 SDK 名字，不执行插件初始化代码。两种选项均复用已有 `Frida::Gum`，否则通过 `DST_SDK_GUM_ROOT` 指向与目标架构匹配的 `include/`、`lib/` 目录。例如使用本仓库的 macOS x86_64 共享库：

```sh
cmake -S 3rd/native-sdk -B builds/sdk-gum -G Ninja -DCMAKE_OSX_ARCHITECTURES=x86_64 \
    -DDST_SDK_GUM_IMPORTS=ON -DDST_SDK_GUM_ROOT="$PWD/3rd/frida-gum/osx"
cmake --build builds/sdk-gum
ctest --test-dir builds/sdk-gum -R 'sdk-(gum-imports|direct-imports)' --output-on-failure
```

宿主管理 Gum 初始化和释放。已初始化 Gum 的宿主无需重复初始化。`sdk-gum-imports` 不调用 `nm`，`sdk-direct-imports` 另用 `nm` 交叉核对。以下代码放在宿主加载前的检查阶段：

```cpp
#include "DstBindings.hpp"
#include "GumImports.hpp"

auto inspect(const std::filesystem::path& plugin, native_sdk::PluginFormat format,
             const std::string& platform, native_sdk::Image image,
             const native_sdk::Callbacks& callbacks, const native_sdk::CheckProvider& check) {
    const auto names = native_sdk::read_sdk_imports(plugin, format);
    const std::vector<std::string_view> views(names.begin(), names.end());
    return native_sdk::plan_imports(native_sdk::generated::symbols(), views,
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

native_sdk::BindingPlan preflight(std::span<const std::string_view> names,
                                const std::string& platform, native_sdk::Image image,
                                const native_sdk::Callbacks& callbacks,
                                const native_sdk::CheckProvider& check) {
    return native_sdk::plan_imports(native_sdk::generated::symbols(), names,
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
using namespace native_sdk;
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
    auto links = native_sdk::make_link_plan(plan, "my-plugin");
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

`LinkPlan::roots` 标识全部根，不能根据 `modules.back()` 推断。即使根没有导入也会保留；同时作为根和依赖的提供库只出现一次。

### 宿主模块生命周期

1. 框架按计划逐个调用 `map`，再逐个调用 `link`。两者只能借用框架创建的 `ApprovedModule`，不能保存其引用。后端负责确保映射的是检查过的同一镜像，按 `links()` 绑定并验证符号来源，失败时抛异常。
2. `link` 返回 `ModuleEntrypoints`，不调用入口。离线发现的生命周期模块必须返回完整函数对，纯链接模块必须返回空对；不一致按链接失败隔离。
3. 框架按启动依赖调用初始化，纯链接模块停在 `Linked`。显式服务补充通过 `RuntimeOptions::policies` 和 `available_services` 输入。
4. 宿主退出时先停止外部调用，再显式调用一次 `shutdown()`。析构不会代替关闭。首个停止异常中断后续操作以保留依赖，`shutdown_failure()` 单独记录错误。模块保持驻留，但停止后不得再调用依赖其状态的接口。

`sdk-module-lifecycle` 用模拟宿主操作验证阶段顺序和失败行为。该组件不进入 `native_sdk_runtime`，尚未替换注入器现有的 `DynamicPluginLoader` 或 `PluginHost`，也不管理操作系统在加载期间执行的初始化代码。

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
    using namespace native_sdk;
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
using namespace native_sdk;
bool has_simulation(const dst::Controller* self); // 宿主提供定义

bool query(const dst::Controller* controller) {
    BindingRuntime runtime(generated::symbols(), "win", {});
    runtime.bind_custom<"Controller::HasSimulation() const">(has_simulation);
    return runtime.invoke<"Controller::HasSimulation() const">(controller);
}
```

此例用空镜像演示独立调用。实际使用时可在初始化期间注册一次并复用实例。状态从 `AwaitingCustom` 变为 `Callable`，始终没有 `resolution` 或 `target()`。符号库不会覆盖当前平台的显式实现。`bind_custom` 不能替代失败、歧义或缺失的原生绑定；直接对 `custom()` 调用 `resolve` 返回 `NoLocator`。

## 用外部符号数据库补全声明

无需修改 `.bro` 或重新生成头文件。使用 [export_symbols.py](../../tools/symmatch/export_symbols.py) 将 Ghidra 的名字表导出为带平台信息的 JSON。下面是可从仓库根目录运行的合成示例；`Simulation.bro` 在此仅作为计算测试摘要的文件，并非实际模块。

```sh
python3 tools/symmatch/export_symbols.py --platform win --base 0x1000 \
    --names 3rd/native-sdk/tests/Names.tsv --module 3rd/native-sdk/tests/Simulation.bro --out builds/sdk/demo
```

实际使用时 `--base` 必须和分析时的镜像基址一致，`--module` 指向对应的原始二进制。旧导出不带平台时需用 `--platform` 重新导出。省略该选项不会改变旧导出格式。

```cpp
#include "DstBindings.hpp"

native_sdk::BindingRuntime initialize(native_sdk::Image mapped_image,
                                    const std::string& measured_sha256,
                                    const native_sdk::Callbacks& callbacks) {
    using namespace native_sdk;
    DatabaseInput db{"builds/sdk/demo/Simulation.bro.symbols.json", measured_sha256};
    return BindingRuntime(generated::symbols(), "win", mapped_image, callbacks, db);
}
```

- `measured_sha256` 由宿主独立计算，必须是原始模块文件的 64 位小写十六进制 SHA-256 字符串。不能直接回填 JSON 内的摘要。运行时比较身份，不自行从内存计算文件摘要，也不验证数据库签名。只加载可信来源的数据库。
- `ranges` 每行为 `[起始 RVA, 结束 RVA（不含）, 名称]`，均相对 `mapped_image[0]`。传入完整的 RVA 布局镜像，不是磁盘文件字节或单独的 `.text`。平台或摘要不匹配、JSON 格式错误会在执行任何定位回调前抛出异常。
- 默认要求完整规范键，如 `Simulation::Update(double)`。若导出仅有 `Controller::GetSimulation` 这类限定名，可显式设置 `db.allow_unique_names = true`。仅在整个 SDK 内该名称对应一个函数时尝试匹配，不能证明游戏本身不存在其他重载。不会自动解码 ABI 名字。
- 只补全当前平台缺少显式绑定的函数，不新增公开符号，不覆盖 `inline`、固定位置或失败的定位规则。重复位置去重，多个不同位置报告 `Ambiguous`，越界报告 `OutOfRange`。`find(key)->database_source` 记录来源路径。成功仅进入 `Located`，不会自动获得调用权限。

完整用例见 [DatabaseTest.cpp](tests/DatabaseTest.cpp)。

## 在 C++ 中执行规则

`native_sdk_runtime` 的 [Resolution.hpp](runtime/Resolution.hpp) 接受一条已选定的规则、只读字节区间和按用途注册的回调。所有位置都是相对于该区间起点的字节偏移，`0` 有效。以下示例使用合成数据，不涉及游戏进程：

```cpp
using namespace native_sdk;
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
