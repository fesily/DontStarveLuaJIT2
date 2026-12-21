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

仅支持 Jolt v5.7.0。离线构建传 `-DDS_JOLT_SOURCE_DIR=/path/to/JoltPhysics`。
如果构建目录缓存了其他版本，请改用新目录。

`DJ_EXPERIMENTS` 打开阶段计时和调度实验。`DJ_FLIGHT`（含实验）与
`DJ_WARM_CLEAR100` 互斥，均默认关闭。后两者只改构建目录内的 Jolt 源文件副本。
启用任一选项时，[构建脚本](patches/apply.cmake) 校验对应版本的源文件，
在 `patched-jolt/` 内用 `git apply` 应用 `patches/5.7.0/` 下的标准补丁：

- [0001](patches/5.7.0/0001-contact-warm-start-guard.patch) 仅调整接触热启动，
  判定见 [warm_clear.hpp](src/warm_clear.hpp)，不限制本步新冲量。
- 仅 Flight 继续应用 [0002](patches/5.7.0/0002-flight-probes.patch)，
  将固定 C100 改为运行时试验选择，并记录接触冲量和限速前速度。基线不清除历史。

C100 按点处理法向，
但同一接触流形共享两条切向摩擦约束和一条角摩擦约束，因此共享摩擦取各点最小
保留比例。录制时仅首点携带共享切向冲量。
