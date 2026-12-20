# DST 离线知识工具

`dst-knowledge` 使用 Native SDK 的声明模型和符号文档读取器。原 `dst-sdk` 的 `--knowledge`、`--types`、`--layout`、`--archive` 改由此程序处理，归档格式不变。生成 SDK 仍使用 `native-sdk`。

从主仓库根目录构建。运行全部测试时会同时构建 SDK；只需要工具时可使用 `--target dst-knowledge`。

```sh
cmake -S tools/dst_knowledge -B builds/knowledge -G Ninja
cmake --build builds/knowledge
ctest --test-dir builds/knowledge --output-on-failure
```

## 离线知识与证据审查

接 [SDK 符号数据库导出示例](../../3rd/native-sdk/README.md#用外部符号数据库补全声明)：

```sh
builds/knowledge/dst-knowledge --knowledge builds/sdk/demo/Simulation.bro.symbols.json 3rd/native-sdk/tests/Simulation.bro
```

可重复 `--knowledge 文件`，也可省略 `.bro` 单独查看数据库。每个 `(platform, module_sha256)` 独立报告。合成示例输出 `unique=2/4 unmatched=3 conflicts=0`：四个公开普通函数中两个有唯一入口候选，另有三个名称没有精确匹配。这里不统计显式绑定或规则的解析结果。不同开始 RVA 视为入口歧义，保留所有来源并返回非零；相同入口的不同结束位置不会引起入口冲突。未匹配名称也参与歧义检查，裸名可能代表多个重载。

[Knowledge.hpp](Knowledge.hpp) 属于 `dst_sdk_knowledge`。`import_symbols(knowledge, path, revision)` 保留原名、区间、模块名、来源路径、可选修订号和从零开始的行索引，按 `image_base + RVA` 查找导出器的 `provenance`。相同证据重复导入幂等。离线读取只检查摘要格式，不独立确认模块身份。

`review_entries(model, knowledge.at(scope), aliases)` 只生成审查视图，默认精确匹配。可通过 `aliases` 显式映射已审查的原名到公开函数键，不会改写 `.bro`、生成物或运行时绑定。导入状态一律是 `Observed`，即使带有工具标签也不例外。`verified_entry()` 要求公开函数有唯一未驳回的入口且存在 `Verified` 证据；`Rejected` 仍保留在报告数据中。当前验证状态和推导引用仅为 C++ 数据，尚无持久化审查记录或自动失效传播。入口证据不能证明原型、布局或 ABI。参见 [KnowledgeTest.cpp](tests/KnowledgeTest.cpp)。

## 类型知识审查

```sh
builds/knowledge/dst-knowledge --types 3rd/native-sdk/tests/Simulation.bro 3rd/native-sdk/tests/Bindings.bro
builds/knowledge/dst-knowledge --types 3rd/native-sdk/tests/Simulation.bro 3rd/native-sdk/tests/Conflict.bro
```

`--types` 只比较 `.bro` 声明里的字段类型、返回类型和各参数类型，不检查绑定。第二条命令预期返回非零：`Simulation::Update(float)` 的返回值有 `void` 和 `int` 两种说法，参数仍一致。不同参数列表默认是不同重载；外部来源只有在确认同一身份后才能通过 `add` 向同一个参数槽提交不同类型。

`parse_type` 处理 Broma 类型子集。`Type::layers` 取代原 `indirection` 字符串，按从内到外的顺序记录指针、常量指针、左值和右值引用；`spelling()` 输出规范拼写。按值参数去掉顶层 `const`，字段数组长度来自声明的 `array_count`。模板仍按名称处理，不解析任意 C++ 声明。

```cpp
using namespace native_sdk;
TypeKnowledge types;
types.observe(import_broma("3rd/native-sdk/tests/Simulation.bro"));
BuildScope build{"win", measured_sha256};
Evidence source{{"layout.tsv", "r1", 7}, "demo", "fixture", {}};
TypeSubject field{"Simulation::mCount", TypeProperty::FieldOffset};
types.add(field, {std::uint64_t{0}, "0", source, build});
auto report = types.review(build);
```

`review()` 仅审查公共断言，`review(build)` 再纳入该平台和模块摘要下的断言。大小、对齐与字段偏移以字节计，必须指定构建。示例中的零是有效的观测值，并非实际游戏偏移。未知值使用 `std::monostate`，保留证据但不参与候选比较。只有唯一且有验证证据的候选才由 `verified_value()` 返回。布局数据不会改变生成的 C++ 类或运行时。

参见 [TypeKnowledge.hpp](TypeKnowledge.hpp) 和 [测试](tests/TypeKnowledgeTest.cpp)。

## 可选的 Android ARM64 头文件导入器

`DST_SDK_CLANG_ROOT` 指向同一套 LLVM 的安装前缀，需包含 `bin/clang`、`include/clang-c/Index.h`、`lib/libclang` 和 Clang 内置头文件。默认不启用，运行时不依赖 LLVM。以下使用本机 Homebrew LLVM 16：

```sh
cmake -S tools/dst_knowledge -B builds/knowledge-clang -G Ninja -DDST_SDK_CLANG_ROOT=/opt/homebrew/opt/llvm@16
cmake --build builds/knowledge-clang
builds/knowledge-clang/dst-knowledge --types --clang-android64 3rd/native-sdk/tests/Simulation.hpp 3rd/native-sdk/tests/Simulation.bro
builds/knowledge-clang/dst-knowledge --types --clang-android64 3rd/dst/game_decompiler/types_android_2.3.1.hpp
```

`--clang-android64` 可重复，仅用于 `--types`，同次输入应属于同一目标版本。以 `aarch64-linux-android21`、C++17 freestanding 解析，禁用宿主系统头文件，保留 LLVM 内置头文件和相对引用。只收集主文件声明，跳过函数体；解析出现错误即终止。此配置不是完整 NDK 工程环境。

`records` 统计不同类和结构体名称（含前置声明），`declarations` 统计导入的字段和函数等声明。`skipped` 是显式跳过的节点数，具体位置输出至标准错误，例如类模板、位域、函数指针签名；不统计未遍历子树或忽略的枚举、别名等节点。`__ret` 和 `auto` 返回值保留原文并记作未知。`unique` 统计有唯一已知候选的字段、返回值和参数属性占全部已收录属性的比例，`shared` 是其中 Clang 和 Broma 均提供相同已知值的数量。冲突返回非零。这里不比较基类或虚表，也不验证布局、ABI 或游戏二进制。

链接 `dst_sdk_knowledge` 后可通过 [import_android_header](ClangImport.hpp) 取得 `ClangUnit`。`records` 保存直接基类名称，`declarations` 保留静态、虚方法及成员 `const` 等信息。跨构建使用 `unit.observe(types, BuildScope{"android64", measured_sha256}, revision)` 限定证据范围；省略作用域会把类型声明作为公共观测，仅适合单目标审查。不会自动生成公开接口。参见 [ClangTest.cpp](tests/ClangTest.cpp)。

## Android ARM64 对象布局

额外启用 `DST_SDK_LAYOUT` 需要同一 LLVM 安装前缀里的 Clang C++ 开发头文件、`clang-cpp` 和 `LLVM` 动态库。此功能默认关闭，运行时无新增依赖。以下命令按完整限定名查询单个类，不需要游戏二进制：

```sh
cmake -S tools/dst_knowledge -B builds/knowledge-clang -G Ninja \
    -DDST_SDK_CLANG_ROOT=/opt/homebrew/opt/llvm@16 -DDST_SDK_LAYOUT=ON
cmake --build builds/knowledge-clang
builds/knowledge-clang/dst-knowledge --layout cSimulation --clang-android64 \
    3rd/dst/game_decompiler/types_android_2.3.1.hpp
```

`--layout` 从 Clang 的 `ASTRecordLayout` 读取完整对象的大小、对齐、直接基类和直接具名字段，以十六进制字节显示。`virtual-base` 仅指查询类型作为最派生完整对象时的直接虚基类，不能在其他派生类中复用。具名位域的字节偏移标为 `?`，零偏移显示为 `+0x0`。跳过匿名字段、联合体和模板定义或特化；只有前置声明时查询失败。不会从注释推断数据。

将布局加入 [TypeKnowledge](TypeKnowledge.hpp) 时必须指定构建：

```cpp
#include "ClangLayout.hpp"

using namespace native_sdk;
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
builds/knowledge/dst-knowledge --archive save builds/sdk/r1.json r1 \
    --bro 3rd/native-sdk/tests/Simulation.bro --id fn-001 'Simulation::Update(float)'
builds/knowledge/dst-knowledge --archive save builds/sdk/r2.json r2 --from builds/sdk/r1.json \
    --bro 3rd/native-sdk/tests/Simulation.bro --bro 3rd/native-sdk/tests/Bindings.bro \
    --revise fn-001 'Simulation::Update(float)' 'Simulation::Update(float)'
builds/knowledge/dst-knowledge --archive show builds/sdk/r2.json fn-001
```

每个 `save` 追加一个名称唯一、独立审查的输入批次。`--from` 保留原修订，但不把旧证据复制进新批次。输出目录必须存在并支持硬链接，输出路径必须是新文件。`show` 不需要 Clang 或原始文件；省略 ID 显示全部修订，指定 ID 只列出明确关联该 ID 的修订，计数仍是整个批次的统计。

- `--id ID KEY` 首次登记人工分配的稳定标识。`--revise ID OLD NEW` 要求 `OLD` 与该 ID 最近一次登记的键一致，`NEW` 必须出现在本批次中。上例键保持不变；确认改名或纠正原型时，把第二个键换成新的完整键。不同重载不要共用 ID。历史键不可转让给其他 ID，不按名称相似度或地址自动合并。未登记的知识也会保存。
- 输入可重复：`--bro 文件` 保存声明键与类型观测；`--symbols 文件` 保存带构建范围的入口证据；`--android64 模块SHA256 头文件` 需要启用 Clang，启用布局组件时还保存编译器推算的布局。摘要必须对应原始模块，不是头文件。保存的来源路径可能是绝对路径，分享前检查。
- [KnowledgeArchive](KnowledgeArchive.hpp) 的 `revisions()` 可按批次访问 `entries`、`types`、`declarations` 和 `identities`。`types.review(build)` 仍遵循构建隔离。快照保留验证状态、原始类型拼写、来源与推导引用，不保存完整 AST、可执行回调、绑定规则或运行时调用权限。它不能代替 `.bro` 源文件；不自动传播验证状态或重新验证依赖。只加载可信快照。

完整用例见 [ArchiveTest.cpp](tests/ArchiveTest.cpp)。

### 比较知识批次

沿用上面的归档，用不依赖 LLVM 的 CLI 即可比较：

```sh
builds/knowledge/dst-knowledge --archive diff builds/sdk/r2.json r1 r2
builds/knowledge/dst-knowledge --archive diff builds/sdk/r2.json r1 r2 --id fn-001
```

[diff_knowledge](KnowledgeDiff.hpp) 按属性返回两侧快照，CLI 仅展开变化行。`differences` 和 `unchanged` 统计属性行（含 ID、声明），不是函数数。成功比较返回 0，即使存在差异。

- 两批都登记同一个 ID 时，允许键名、原型不同；只有两边都未登记 ID 的键才按完整键名比较。`new-in-batch` / `missing-in-batch` 仅代表本批有无记录，不推断新增或删除。`--id` 不追认未登记的同名键。
- 每侧自动选唯一构建；多构建时分别传 `--old-build PLATFORM SHA256`、`--new-build PLATFORM SHA256`。不跨平台比较。无构建的一侧只看公共事实。v1 的声明键和 ID 属于整批，构建选择只过滤入口及带作用域的类型事实。
- `changed` 比较规范化值和验证状态的集合，保留未知、被拒绝和冲突的证据，零是有效位置。来源路径、行号、重复次数、原始拼写、入口范围终点的变化不单独算差异。`verified` 描述已有证据，不代表可调用。
- `build-changed` 独立于属性计数，即使 RVA 和布局数字相同也要复核。`review=` 仅提示直接影响，不修改快照、继承验证状态或自动使下游依赖失效。v1 未保存的调用约定、方法标志等无法比较。
