# 无测量窗口接管

2026-12-19，macOS arm64 托管 Android DST 2.3.1。`--multi-runtime` 是显式选择的实验模块，不改变默认后端。它不注册 `DST_BULLET_MEASURE`，也不要求脚本通知测量起止。仍需加载适配模块和指定的本机 Jolt 动态库，并非 Android 真机发行包。

## 路径

- [运行入口](../../../../3rd/jolt_adapter/runtime_step.hpp)复用原外层时钟和单步接管。世界构造时登记，第一次实际物理子步才创建宿主，步末清力后派发碰撞，析构时释放队列和宿主。
- 使用自适应调度、双方订阅取或、地形与已支持的船体约束。本次宿主开启 C100。保留 Bullet 动态 AABB、配对和逐子步同步；不启用六窗冻结、合并或实验调度。不能套用 [TRIPLE_LONG](TRIPLE_LONG.md) 的优化版收益。
- 不依赖 `g_metrics`、窗口计时或常规统计输出。底层加载日志和异常诊断保留。能力限制仍适用：不支持的输入可能中止进程，不在已部分推进的世界内回退。

## 复现

从仓库根目录运行，使用新输出路径，确保无其他托管游戏进程且可用空间至少 4 GiB。以下使用已有的 C100 宿主和 `builds/fixture-v2`。

```sh
host=builds/jolt-c100-v1/libdj_backend.dylib
python3.12 -B tests/jolt/tools/build_capture.py builds/runtime-new --multi-runtime "$host"
env ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py builds/runtime-smoke-new \
  --runtime-smoke --module builds/runtime-new/libbullet282_stock.so --host "$host"
```

## 验证

[原生测试](../../adapter/tests/runtime_test.cpp)通过真实 Bullet 外层步进、虚函数适配和动态加载的 Jolt 宿主，检查三个独立世界的零步、请求三步截为两步、单边订阅、未订阅时仍有物理点、销毁其中一个后继续步进。不是网络联机测试。

游戏证据目录：`builds/jolt-runtime-smoke-20261219-a/`，查看 `summary.json`、`game.log` 和 `mapped-text-files.txt`。模块 `builds/jolt-runtime-independent-v1/libbullet282_stock.so`，SHA-256 `512741efb959c4bd98ad9d5b0c51a1f4dcc4d3026288a148fd09203fcc089d83`。

- HUD、快照回放、模块安装和宿主映射均确认。1504 场景预热 180 ticks，Lua 断言测量函数不存在。未开启弹丸唤醒或玩家保护。
- [小物体测试](../../tools/soak_churn.lua)完成 30 批，每批 16 对，仅一侧订阅。创建和移除各 960 个，累计 11,552 次回调，检查了回调对象、每批最低回调数和删除后的有效性。回调数不是唯一碰撞对数。
- `runtime_smoke_passed=true`、`inputs_unchanged=true`、异常列表为空。未记录游戏各世界的逐步计数，不能据此断言每个世界的覆盖率。
- `c_shutdown(false)` 后 20 秒超时，驱动发送 SIGKILL，游戏退出码 -9，驱动退出码 1。**功能通过，正常退出未通过**。该测试不采集性能窗口。
