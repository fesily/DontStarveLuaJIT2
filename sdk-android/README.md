# DST Android SDK

Android 专用 SDK，共享 `3rd/native-sdk/` 的编译器、绑定运行时与模块模型，独立维护游戏契约、ABI、对象布局和定位知识。

## 当前范围

当前包含 DST Android 2.3.1 arm64 的 Bullet 完整声明集与核心引擎首批类型，声明与符号来自 `3rd/dst/game_decompiler/types_android_2.3.1.hpp`：

| 目录 | 内容 |
| --- | --- |
| [`declarations/bullet.bro`](declarations/bullet.bro) | `btRigidBody`、`btDbvtBroadphase`、`btDefaultCollisionConfiguration`、`btCollisionDispatcher`、`btSequentialImpulseConstraintSolver` 的完整方法集，`btDiscreteDynamicsWorld` 虚表槽，`btMotionState` / `MyMotionState`，以及不透明 `btCollisionShape` / `btDynamicsWorld` / `btContactSolverInfo` |
| [`declarations/engine-core.bro`](declarations/engine-core.bro) | `NdkVector`、`NdkTreeHead`、`Mutex`、`cHashedString`、`cHashedStringCSL`、`cStdString`、`cSimTime`、`cCameraInfo`、`cSimulation`、`SceneGraphNode`、`cEntity`，以及 `gUseThreadedPhysics` 等全局数据符号 |
| [`bindings/android64/bullet.bro`](bindings/android64/bullet.bro)、[`bindings/android64/engine-core.bro`](bindings/android64/engine-core.bro) | 每条方法对应 `types_android_2.3.1.hpp` 注释中的 Itanium ELF 符号名；`btDiscreteDynamicsWorld::vtable` 对应 `_ZTV23btDiscreteDynamicsWorld` |
| [`tests/ContractTest.cpp`](tests/ContractTest.cpp) | 运行生成表、检查 SDK 导入名和原生定位符号，启用 Clang 时逐条关联参考声明 |
| [`loader/AndroidBackend.cpp`](loader/AndroidBackend.cpp) | 配置契约、候选文件和 Mac.apk 镜像查询 |
| [通用 ELF 后端](../3rd/native-sdk/platform/elf/) | 封装 Frida Gum，检查 ELF、映射模块、核对入口和绑定 `NativeTarget` |
| [`loader/AndroidResident.cpp`](loader/AndroidResident.cpp) | 通过 `dl_iterate_phdr` 检查驻留镜像，通过游戏句柄查找原生符号 |
| [`loader/SdkLoader.cpp`](loader/SdkLoader.cpp) | 将 Guest 的构造、析构事件交给 SDK Framework |
| [`hook/AndroidHook.hpp`](hook/AndroidHook.hpp)、[`hook/AndroidHook.cpp`](hook/AndroidHook.cpp) | 插件侧 Android arm64 补丁层：ELF64 镜像定位、符号解析、按函数地址查找 PLT 槽、遍历 `_ZTV*`/`.rela.plt`/`.rela.dyn` 批量替换符号、可恢复的指针槽补丁 |
| [`../tests/android/fixture_console.cc`](../tests/android/fixture_console.cc) | SDK 插件夹具：通过生成头导入符号地址，调用 hook 层完成 vtable/PLT 补丁；导出生命周期入口 |

模板或命名空间类型（如 `KleiMath::Vector3<float>` 参数）的方法暂未纳入生成契约：当前 C++ 生成器不支持这些类型。

当前 C++ 生成器支持带 `layout` 的静态字段、非虚继承和从地址点起算的虚表槽。Bullet 插件直接使用生成的 `dst::btDiscreteDynamicsWorld`、`dst::btRigidBody`、`dst::btCollisionDispatcher` 字段与 `dst::btDiscreteDynamicsWorldVTable` 回调类型，不维护裸偏移访问。

绑定使用 `symbol("...")` 定位器。Android 的 `lookup_symbol` 返回 `libDontStarve.so` 内的相对偏移。框架对函数检查可执行段和 ARM64 指令对齐，对数据检查类型对齐和整个声明范围可读。参考头注释不是实际 ELF 导出证明。

## 使用

`sdk-android` 作为独立工程构建，依赖 `3rd/native-sdk/`，`3rd/native-sdk/` 不反向依赖本目录。启用 Clang 时可运行类型对照：

```sh
cmake -S sdk-android -B builds/sdk-android -G Ninja -DDST_SDK_CLANG_ROOT=/opt/homebrew/opt/llvm@16
cmake --build builds/sdk-android
ctest --test-dir builds/sdk-android --output-on-failure
```

[CMakeLists.txt](CMakeLists.txt) 通过 [Native SDK 的 CMake API](../3rd/native-sdk/cmake/NativeSdk.cmake) 声明 `DstSDK`、命名空间 `dst` 和 ABI `1`。`android-contracts` 目标生成 `builds/sdk-android/android-contracts/`，模块描述与宿主摘要由同一次摘要计算生成。未启用 Clang 时仅生成通用元数据，测试符号名是否出现在参考注释中，不验证逐条关联。启用 Clang 后使用目标后端，并交叉编译 [Consumer.cpp](tests/Consumer.cpp) 为 ARM64 对象，不依赖 NDK 链接环境。仅手动生成声明、绑定和导入头的等价命令：

```sh
builds/sdk-android/sdk/native-sdk --emit-cpp builds/android-sdk --target aarch64-linux-android21 \
    sdk-android/declarations/bullet.bro \
    sdk-android/declarations/engine-core.bro \
    --bind android64 sdk-android/bindings/android64/bullet.bro \
    --bind android64 sdk-android/bindings/android64/engine-core.bro
```

启用 Clang 时还会生成 `NativeModule.hpp`、契约摘要与 fixture 插件。仅生成契约无需 Gum。若本机 Gum 和 Clang 架构一致，可在上述配置中增加 `-DDST_SDK_GUM_ELF=ON -DDST_SDK_GUM_ROOT=...`，同时运行后端测试。使用仓库中的 macOS x86_64 Gum 时，可单独读取上一步生成的 ARM64 测试产物：

```sh
cmake -S sdk-android -B builds/sdk-android-gum -G Ninja \
    -DCMAKE_OSX_ARCHITECTURES=x86_64 -DDST_SDK_GUM_ROOT="$PWD/3rd/frida-gum/osx" \
    -DDST_ANDROID_TEST_ARTIFACTS="$PWD/builds/sdk-android"
cmake --build builds/sdk-android-gum
ctest --test-dir builds/sdk-android-gum --output-on-failure
```

这两个后端测试使用真实 Gum 和 ARM64 ELF，模拟驻留镜像，不执行游戏代码。单独运行测试不是正式加载的前置步骤。

当前 Loader 仅面向 macOS Mac.apk 的 Android ARM64 Guest。`ANDROID_GUM_ROOT` 必须提供 Android ARM64 版本的 `include/frida-gum.h` 和 `lib/libfrida-gum.*`，不能使用 macOS 库。使用同一批契约头构建 Guest 共享库，框架和运行时静态链接进 Loader：

```sh
cmake -S sdk-android -B builds/sdk-android-guest -G Ninja \
    -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake" \
    -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-21 -DANDROID_STL=c++_static \
    -DDST_SDK_GUM_ROOT="$ANDROID_GUM_ROOT" \
    -DDST_ANDROID_CONTRACTS="$PWD/builds/sdk-android/android-contracts"
cmake --build builds/sdk-android-guest
```

Android 加载验证（Mac.apk runtime）：

```sh
python3 tests/android/enter_game.py --log /tmp/dst231_enter_game.log
```

脚本只预加载 `builds/sdk-android-guest/libdst_sdk_android_loader.so`，通过 `DST_SDK_ANDROID_MODULES` 指定候选文件（冒号分隔），默认是 `builds/sdk-android/android-fixture/libfixture_console.so`。可用 `--sdk-loader` 和 `--sdk-plugin` 修改路径。Guest 内的框架读取描述符并按启动策略执行，不把文件列表当成强制启动列表。只使用运行期间不会被替换的可信文件；映射前比对文件内容不能防止并发替换。脚本强制结束进程，不验证析构。

Mac.apk 默认隔离 Android 环境，Guest 的 `getenv` 读不到宿主设置的模块列表。`enter_game.py`、Bullet 和 Jolt 测试仅对运行时子进程设置 `MACAPK_ANDROID_ENVIRON=0`，并从白名单构造子进程环境。此模式下 Guest 可见整个子进程环境，请勿在终端全局导出该开关或传入完整的 `os.environ`。

`sdk-android-contracts` 按规范签名找到 Clang 声明，再核对同一行的完整符号。类型库使用扁平化类型，例如 `BitStream` 对应 `RakNet::BitStream`，`btRigidBodyConstructionInfo` 对应 `btRigidBody::btRigidBodyConstructionInfo`。此检查不证明投影后的布局、静态成员身份或调用 ABI。当前 128 条参考声明的返回类型均为 `auto` 或 `__ret`，契约中的返回类型仍需独立验证。以下报告的 `conflicts=0` 只表示已知类型没有冲突：

```sh
builds/sdk-android/knowledge/dst-knowledge --types --clang-android64 \
    3rd/dst/game_decompiler/types_android_2.3.1.hpp \
    sdk-android/declarations/bullet.bro \
    sdk-android/declarations/engine-core.bro
```

## 原生导入

原生 Provider 由框架统一提供。已发布的声明和平台绑定是调用契约，新增受支持的普通方法只需更新 DSL 并重新生成契约，Android 后端不维护白名单。当前实验契约中尚未独立核实的原型须在发布前审查，尤其是返回类型。尚未接入编译型 Provider 重绑定或动态服务访问器。

消费者直接写 `body->setDamping(linear, angular)`，保留编译器生成的 SDK 强导入。框架选择原生目标后，后端在映射与初始化之间核对驻留描述符、符号表和重定位表，再把所有获准槽直接写为游戏函数或数据地址。**不要在 ELF 构造函数中访问 SDK**。

| SDK 声明 | 重定位 | 目标槽 |
| --- | --- | --- |
| 函数调用 | `.rela.plt` 的 `R_AARCH64_JUMP_SLOT` | `.got.plt` |
| 函数地址引用 | `.rela.dyn` 的 `R_AARCH64_GLOB_DAT` | `.got` |
| `global` / `vtable` | `.rela.dyn` 的 `R_AARCH64_GLOB_DAT` | `.got` |
| `dynamic` 字段 | `.rela.dyn` 的 `R_AARCH64_GLOB_DAT` | `.got`，指向偏移值而非游戏对象 |

所有 SDK 重定位都要求零加数，槽可写且不在 RELRO 页内；后端不修改页面权限。`global T* p` 绑定 `&p`，不读取指针值。虚表按声明指定的起点绑定，偏移由普通定位规则表达。允许纯数据模块没有 PLT。函数地址引用（含 `-fno-plt` 产生的函数 `GLOB_DAT`）绑定为游戏函数入口地址。Loader 只解析并绑定声明符号；拿到地址后如何 hook、替换指针或恢复由插件用自身实现或 Frida 等模块完成。

映射必须能容纳尚未解析的强导入。Mac.apk 对未解析 PLT 的延迟报错行为不能推导出对 `GLOB_DAT` 的支持。`sdk-android-data` 和 `sdk-android-mixed` 用[独立契约](tests/Data.bro)交叉编译 ARM64 模块，仅测试夹具使用 `-z norelro`。测试模拟驻留镜像，验证全局指针、虚表和混合导入的绑定，不验证 Guest 的 `dlopen`。

`sdk-android-native-provider` 使用[真实 ARM64 测试模块](tests/NativeConsumer.cpp)和模拟驻留镜像，同时验证 `btRigidBody::setDamping` 与 `cCameraInfo::SetMaxDist` 的解析、计划、槽写入及拒绝路径。它不执行 ARM64 代码，也不代替游戏内调用验证。

`fixture_console` 使用 `engine-core.bro` 中的静态布局访问 `self->pNetworkManager`、`manager->pGame` 和 `game->nGameIndex`，不再包含反编译类型头。`cConsoleInput` 单继承 `cStreamInput`；`cGame` 从主基类 `cGameBase` 继承索引，次基类 `cGameEventListener` 对应 `cEventListener<cGameEvent>`，位于 `0xb8`。插件通过生成的 `DstSdk.hpp` 导入 `cConsoleInput::vtable`、`g_bLuaIoOpenWriteSandboxed` 和 `cSimulation::GetConsoleEnabledConfiguration()` 的地址；插件通过 [`hook/AndroidHook.hpp`](hook/AndroidHook.hpp) 的插件侧层定位 PLT 槽并写入 vtable/GOT 指针，Loader 只负责符号解析与导入绑定。`g_bLuaIoOpenWriteSandboxed` 是 Android 2.3.1 的内部字节，使用相对虚表符号的版本专用偏移，升级游戏时须重新核对。更新静态布局后需同步重建 Guest Loader 和插件。独立的 `DataSDK` 夹具通过 `sim->count()` 验证动态偏移导入。
