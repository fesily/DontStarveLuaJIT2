# 独立运行版：按世界冻结与位置合并

2026-12-19，macOS arm64 托管 Android DST 2.3.1。`--multi-runtime-optimized` 与[保守运行版](RUNTIME_SMOKE.md)共用 C100 宿主和步进入口，不要求 Lua 测量函数，不改变默认后端。

## 生命周期

- [每世界状态](../../../../3rd/jolt_adapter/runtime_queries.hpp)随构造登记，最多同时存在 8 个世界，不按角色或累计序号选取。第一次实际提交仍维护宽相，只有在该世界提交阶段进入具体 DBVT 配对函数才确认类型。后续外层步检查宽相身份、延迟配对标志和流形，满足条件才冻结。
- 冻结期间保留代理增删与 UID，跳过动态 AABB 和配对。删除所需的缓存清理单独走已登记缓存。进入[覆盖的入口](../../tools/multi_overlay.py)时，先更新动态 AABB 并补一次延迟配对，再执行原查询。该世界后续保留正常维护，其他世界不变。销毁时归还延迟配对标志，不遍历正在退出的对象。
- 仅在冻结且非全量同步时暂存中间子步位置。末步或恢复时排空，休眠补写沿用 [MotionBatch](../../../../3rd/jolt_adapter/motion_batch.hpp)。不跨外层步，不推迟碰撞派发。
- 前提：每世界独占宽相与缓存，同一世界步进、查询、销毁串行，子步之间不替换刚体数组或 MotionState。保护覆盖世界射线、扫掠、接触查询、DBVT 射线与 AABB、配对缓存获取和哈希缓存 `findPair` 等。**不覆盖**持有缓存指针后直接读取数组、内联读取代理字段、直接遍历树等。恢复不是重跑 Bullet 解算，也不保证缓存逐对精确等价。

## 验证方法

```sh
host=builds/jolt-c100-v1/libdj_backend.dylib
python3.12 -B tests/jolt/tools/build_capture.py builds/runtime-opt-new --multi-runtime-optimized "$host"
env ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py builds/runtime-opt-smoke-new \
  --runtime-smoke --module builds/runtime-opt-new/libbullet282_stock.so --host "$host"
```

验证构建在 `--multi-runtime-optimized` 前加 `--runtime-transitions`，两处输出目录均需换新。`JRUNTIME` 记录冻结、首次实际覆盖中间位置和恢复，序号不是网络角色。常规构建无该日志。

[原生测试](../../adapter/tests/runtime_test.cpp)直接编译同一生成器输出的四个 Bullet 翻译单元。验证零步不确认、首次实际提交、两子步一次发布、代理增删、射线命中移动后的位置、查询后恢复逐步发布、另一个世界独立冻结和缓存访问恢复。另有 36 次短生命周期复用同一 DBVT，模拟提交阶段调用真实配对入口，检查析构清理。不是联机测试。

## 游戏结果

两次独立进程，1504 场景预热 180 ticks，30 批单边订阅小物体，每局创建和删除各 960 个。证据目录均在 `builds/`，查看 `summary.json` 和 `game.log`。

| 构建目录 | 游戏目录 | 回调次数 |
| --- | --- | ---: |
| `jolt-runtime-opt-v1` | `jolt-runtime-opt-smoke-20261219-a` | 11,584 |
| `jolt-runtime-opt-transitions-v1` | `jolt-runtime-opt-smoke-20261219-b` | 11,568 |

验证局 `JRUNTIME freeze` 按 2、1、3 的顺序出现，计数均为 1，即各自完成一个子步后进入冻结。未见 `thaw`。`JRUNTIME merge 3 66 90` 表示世界 3 第 66 个子步首次覆盖 90 次中间写入，不是全局总数。没有证据表明另外两个世界实际合并过，也不能据此推断三个世界的角色或所有访问都被拦截。

两局均 `host_mapped=true`、`runtime_smoke_passed=true`、`inputs_unchanged=true`、`anomalies=[]`。均在请求退出后超时，驱动发 SIGKILL，游戏 -9、驱动 1。**功能通过，正常退出未通过**，不能以此证明游戏完整析构。两局未测 TPS 或物理耗时，不能套用六窗版性能数字。
