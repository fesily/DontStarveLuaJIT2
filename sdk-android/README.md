# DST Android SDK

Android 专用 SDK，共享 `sdk/` 的编译器、绑定运行时与模块模型，独立维护游戏契约、ABI、对象布局和定位知识。

## 当前范围

当前包含 DST Android 2.3.1 arm64 的 Bullet 完整声明集与核心引擎首批类型，声明与符号来自 `3rd/dst/game_decompiler/types_android_2.3.1.hpp`：

| 目录 | 内容 |
| --- | --- |
| [`declarations/bullet.bro`](declarations/bullet.bro) | `btRigidBody`、`btDbvtBroadphase`、`btDefaultCollisionConfiguration`、`btCollisionDispatcher`、`btSequentialImpulseConstraintSolver` 的完整方法集，`btMotionState` / `MyMotionState`，以及不透明 `btCollisionShape` / `btDynamicsWorld` |
| [`declarations/engine-core.bro`](declarations/engine-core.bro) | `NdkVector`、`NdkTreeHead`、`Mutex`、`cHashedString`、`cHashedStringCSL`、`cStdString`、`cSimTime`、`cCameraInfo`、`SceneGraphNode`、`cEntity` |
| [`bindings/android64/bullet.bro`](bindings/android64/bullet.bro)、[`bindings/android64/engine-core.bro`](bindings/android64/engine-core.bro) | 每条方法对应 `types_android_2.3.1.hpp` 注释中的 Itanium ELF 符号名 |
| [`tests/ContractTest.cpp`](tests/ContractTest.cpp) | 运行生成表、检查 SDK 导入名和原生定位符号，启用 Clang 时逐条关联参考声明 |

模板或命名空间类型（如 `KleiMath::Vector3<float>` 参数）的方法暂未纳入生成契约：当前 C++ 生成器不支持这些类型。

绑定使用 `symbol("...")` 定位器。未来由平台加载器实现 `dst::sdk::Callbacks::lookup_symbol(Image, std::string_view)`，返回对应镜像内的相对偏移。参考头注释不是实际 ELF 导出证明。

## 使用

`sdk-android` 作为独立工程构建，依赖 `sdk/`，`sdk/` 不反向依赖本目录。启用 Clang 时可运行类型对照：

```sh
cmake -S sdk-android -B builds/sdk-android -G Ninja -DDST_SDK_CLANG_ROOT=/opt/homebrew/opt/llvm@16
cmake --build builds/sdk-android
ctest --test-dir builds/sdk-android --output-on-failure
```

构建自动生成 `builds/sdk-android/android-contracts/`。未启用 Clang 时仅生成通用元数据，测试符号名是否出现在参考注释中，不验证逐条关联。启用 Clang 后使用目标后端，并交叉编译 [Consumer.cpp](tests/Consumer.cpp) 为 ARM64 对象，不依赖 NDK 链接环境。手动生成目标头的等价命令：

```sh
builds/sdk-android/sdk/dst-sdk --emit-cpp builds/android-sdk --target aarch64-linux-android21 \
    sdk-android/declarations/bullet.bro \
    sdk-android/declarations/engine-core.bro \
    --bind android64 sdk-android/bindings/android64/bullet.bro \
    --bind android64 sdk-android/bindings/android64/engine-core.bro
```

`sdk-android-contracts` 按规范签名找到 Clang 声明，再核对同一行的完整符号。类型库使用扁平化类型，例如 `BitStream` 对应 `RakNet::BitStream`，`btRigidBodyConstructionInfo` 对应 `btRigidBody::btRigidBodyConstructionInfo`。此检查不证明投影后的布局、静态成员身份或调用 ABI。当前 127 条参考声明的返回类型均为 `auto` 或 `__ret`，契约中的返回类型仍需独立验证。以下报告的 `conflicts=0` 只表示已知类型没有冲突：

```sh
builds/sdk-android/sdk/dst-sdk --types --clang-android64 \
    3rd/dst/game_decompiler/types_android_2.3.1.hpp \
    sdk-android/declarations/bullet.bro \
    sdk-android/declarations/engine-core.bro
```

原生模块加载执行链路、Provider 与 ELF 加载适配尚未接入；当前交付为契约、符号绑定与离线验证。
