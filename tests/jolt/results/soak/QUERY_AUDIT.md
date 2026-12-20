# Jolt 接管后 Bullet 宽相查询审计

2026-12-19，macOS 托管 Android DST 2.3.1，1504 原点场景，种子 123456，
预热 180 ticks，连续两窗各 300 ticks。Lua 5.1 / LuaJIT 2.1.ROLLING，
`jit.status()` false。仅做调用计数，含 work/frame 诊断及原子操作，不比较 TPS。

## 结果

`JCTX 3` 是 `summary.json` 标出的测量世界，未按编号推测角色。
两窗 599 + 601 子步。`JCTX 1` 同期 1200 次重叠对维护，其余入口为零；
`JCTX 2` 在首窗前已销毁，无测量数据。以下只列 `JCTX 3`。步内指
`Context::open` 至 `complete`（含派发），不代表调用线程。不同层级不可相加。

| 入口 | 步外 | 步内 |
|---|---:|---:|
| 世界 rayTest / convexSweepTest / contactTest / contactPairTest |0|0|
| DBVT rayTest / aabbTest / getAabb / setAabbForceUpdate |0|0|
| 世界 updateAabbs / performDiscreteCollisionDetection 原实现 |0|0|
| 世界 updateSingleAabb |0|1416965|
| DBVT setAabb |0|1416965|
| DBVT calculateOverlappingPairs |0|1200|
| 世界 addCollisionObject / DBVT createProxy（各） |2568|0|
| 世界 removeCollisionObject / DBVT destroyProxy（各） |2569|0|
| DBVT getOverlappingPairCache |2569|0|
| hashed cache processAllOverlappingPairs |5138|0|
| hashed cache findPair |0|0|

同窗 Lua `TheSim:FindEntities` 分别 60768、64364 次，合计返回 4868007 个条目
（未去重）。这批查找没有体现为上述 Bullet 查询。无法据此确定其内部索引。
3476259 个 Jolt 物理点，零游戏通知。每窗计数截取后在目标世界主动执行
一次世界射线、一次直接 AABB 查询，世界 rayTest、DBVT rayTest、DBVT aabbTest
各命中一次，单列 `control`，未计入表。正控覆盖本模块路径，不保证游戏所有调用
均经重编模块；未覆盖内联读、缓存数组直接访问、其他实现、静态单体或 ghost 查询。

## 决策

该场景每子步约 1181 次动态代理维护，尚未发现需要逐子步刷新树的查询消费者。
下一步优先做实验性关闭 commit 的 `updateSingleAabb` 和 `calculateOverlappingPairs`，
保留 Bullet 对象、位姿、MotionState、代理创建销毁、UID 和过滤字段。遇到依赖树的
调用应报警停止或先刷新，再允许查询，不能悄悄返回旧结果。不能把省下的调用次数
换算成整帧收益，需做同进程交叉计时并观察移除成本。

- `btCollisionWorld.cpp:935,1013,1179` 世界射线和扫掠走宽相 rayTest，
  contactTest 走 aabbTest。`:1191` 指定对象对不查树，可保留 Bullet 窄相。
- `btCollisionWorld.cpp:241` 移除时先清关联对再销毁代理；`btDbvtBroadphase.cpp:211`
  再移除相关对。两次遍历与观测的 2:1 比例吻合，不是游戏读取碰撞对的直接证据。
- `adapter/live.hpp` 的 `prepare` 在子步起点收集新增、删除、传送等命令，
  `adapter/include/backend_api.h` 无即时查询接口。步外直接转 Jolt 可能读到旧状态。
  若遇真实查询，先验证即时同步、过滤和命中回调，再决定按需刷新或转接 Jolt。
- 本局没有验证玩家操作、船、地形切换、带订阅场景或桌面版。默认路径不变。

## 复现

换用新输出目录。只在构建目录插桩，`query_names.inc` 是解析所需的入口清单。

```sh
python3.12 -B tests/jolt/tools/build_capture.py builds/jolt-query-mod-v1 \
  --thread-clock builds/dj-thread-clock-20261219-a.dylib \
  --multi-queries builds/jolt-c100-v1/libdj_backend.dylib
env ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/query-smoke-20261219-a --module builds/jolt-query-mod-v1/libbullet282_stock.so \
  --host builds/jolt-c100-v1/libdj_backend.dylib --measurement-only --protect-player \
  --awake-rocks --work-clock builds/dj-thread-clock-20261219-a.dylib --ticks 600 --span 300 --timeout 240
python3.12 -B tests/jolt/tools/query_counts.py builds/query-smoke-20261219-a
```

模块 SHA-256 `bfc44bfc57db0b65dc21e47907743fe5664df671765a9e44038b41fc66afc799`，
宿主 `d126f23e334d07851487c07166d4089b50a86542b0d54ebf422422bc0e458fa1`。
`validated_measurement`、`validated_windows`、`inputs_unchanged`、`host_mapped`
均真。测后 `game-quit-timeout`，夹具 SIGKILL (-9)，CLI 退出 1。
