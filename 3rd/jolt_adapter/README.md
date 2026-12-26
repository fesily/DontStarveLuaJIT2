# DST Jolt 适配层（Linux Native SDK 端口）

项目自己的 Bullet 2.82 → Jolt 5.7.0 桥接代码，不是 Jolt 源码副本。默认构建生成
`libdj_backend.so`（Windows 为 `dj_backend.dll`），不依赖 Bullet、游戏或测试目录；C ABI 位于
[`include/backend_api.h`](include/backend_api.h)，宿主在
[`integration/backend_api.cpp`](integration/backend_api.cpp)，Jolt 实现在
[`src/jolt_backend.cpp`](src/jolt_backend.cpp)。构建产物与共享 Jolt（若配置为共享/模块库）
随 `plugin_physics_jolt` 一起部署在 `plugins/plugin_physics_jolt/`，由插件只从自身目录加载
（Windows 支持 `.pkg` 孪生安全物化），不进入 `deps/`。

来源：`origin/bullet` `295d2abdad0ee1d2d491ade9ad38a284fdf3bda8` 的
`3rd/jolt_adapter/`（选择可移植的 C ABI / Jolt 后端 / 补丁子集；Bullet 源覆盖宿主头
`body_*.hpp`、`live.hpp`、`input/`、`output/`、`integration/world_adapter.cpp` 等 Android
专用部分未纳入）。Linux 端由 `sdk_physics_jolt` provider 通过 `dj_get_api` 使用；
`DJApi` 在本端口末尾追加了 `ray_test` / `aabb_test` 查询后缀（旧字段布局不变）。

仅支持 Jolt v5.7.0，固定提交 `cf16769bb0ede9c45d57d06068ff0689e9702f5c`（子模块
`3rd/JoltPhysics`，MIT 许可）。离线构建传 `-DDS_JOLT_SOURCE_DIR=/path/to/JoltPhysics`；
未传时默认使用相邻的 `3rd/JoltPhysics`。Jolt 以 x86_64 baseline 编译（关闭
SSE4.x/AVX/AVX2/AVX512/FMA/F16C/LZCNT/TZCNT），避免在仅支持 SSE2 的 DST 机器上 SIGILL。

C ABI 的 `DJBody` 末尾追加 `kinematic` / `sensor` 标志（分别对应 Bullet 的运动学与
`CF_NO_CONTACT_RESPONSE`）；查询后缀同时提供旧接口与流式
`ray_test_stream` / `aabb_test_stream` / `broadphase_ray_test_stream`，后者在遍历时
调用回调过滤（`needsCollision` 拒绝的较近命中不会遮蔽较远有效命中），按 fraction
升序交付全部命中并支持回调提前终止与动态结果集。

`DJ_EXPERIMENTS` 打开阶段计时和调度实验。`DJ_FLIGHT`（含实验）与
`DJ_WARM_CLEAR100` 互斥，均默认关闭；启用时由 [`patches/apply.cmake`](patches/apply.cmake)
校验对应版本源文件并在构建目录的 `patched-jolt/` 内应用 `patches/5.7.0/` 标准补丁。
