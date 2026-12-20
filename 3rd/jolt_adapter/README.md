# DST Jolt 适配层

这里是项目自己的桥接代码，不是 Jolt 源码副本。默认构建只生成宿主动态库
`dj_backend`，不依赖 Bullet、游戏或测试目录，也不会切换游戏后端。

```sh
cmake -S 3rd/jolt_adapter -B builds/jolt-host-570 -G Ninja
cmake --build builds/jolt-host-570 --target dj_backend -j 6
```

- [C ABI](include/backend_api.h) 连接 [宿主入口](integration/backend_api.cpp)
  和 [Jolt 后端](src/jolt_backend.cpp)。每个世界独立持有模拟状态。
- [运行入口](runtime_step.hpp) 由 Bullet 侧编译，保留外层时钟、对象身份和回调派发。
  托管环境的模块生成和验证方法见[测试说明](../../tests/jolt/adapter/README.md)。
- `-DDJ_BUILD_BRIDGE=ON` 另外提供原生 `dj_adapter` 静态库，依赖相邻的
  `../bullet282`，包含 `input/`、`output/` 和 `integration/world_adapter.cpp`。

## 版本与实验

默认固定 Jolt v5.7.0。离线构建传 `-DDS_JOLT_SOURCE_DIR=/path/to/JoltPhysics`。
复现 v5.3.0 时另建构建目录并传
`-DDS_JOLT_COMMIT=0373ec0dd762e4bc2f6acdb08371ee84fa23c6db`。
已有构建目录会保留缓存的版本。历史游戏报告使用旧版。

`DJ_EXPERIMENTS` 打开阶段计时和调度实验。`DJ_FLIGHT`（含实验）与
`DJ_WARM_CLEAR100` 互斥，均默认关闭。后两者只改构建目录内的 Jolt 源文件副本。
v5.3.0 的 C100 按点清除历史法向和摩擦冲量。v5.7.0 仍按点处理法向，
但同一接触流形共享两条切向摩擦约束和一条角摩擦约束，因此共享摩擦取各点最小
保留比例。录制时仅首点携带共享切向冲量，不能与旧版逐点摩擦数据直接比较。
