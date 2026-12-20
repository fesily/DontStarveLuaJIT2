# 八个小胶囊的进程内局部接管

2026-12-18，Mac.apk 托管 Android DST 2.3.1，一次成功的诊断窗口。
测试使用独立快照副本。`stock` 是夹具构建配置，不表示这八个对象仍由 Bullet 解算。
初始世界 245 个对象，Jolt 接收八个胶囊和一个静态平面，线程预算 4。
地面仍留在 Bullet 中服务其他对象。没有替换整个世界，也不做性能推断。

## 结果

120 游戏 tick，240 个 1/60 秒子步，214 次含实际子步的外层发布。
每次求解前及积分后，检查目标仍停用、无 Bullet 接触流形、变换和线速度未变。
写回后从 Bullet 刚体读取的 1,920 个位置均与 Jolt 输出相符。
第 1 到 119 tick 分别从 Lua `Transform:GetWorldPosition()` 读取八个实体，
952 个读数与各自最近一次发布位置的最大距离为 4.99e-8（含日志精度误差）。
没有缺失实体。夹具结束后主动停止进程，退出码 -9，不是正常退出测试。

对照取自[此前同快照 Shadow 的 Bullet 数据](../shadow/summary.json)，非本轮双跑。
八项 `drops.verify` 行为检查通过。高度和距离为世界单位。

| 观察量 | Bullet | 本轮 Jolt |
|---|---:|---:|
| 0.5 / 2 / 6 高度落下的回弹 | 0.042 / 0.131 / 0.378 | 0.042 / 0.055 / 0.235 |
| 零弹性回弹 | 0 | 0 |
| 平地滑行 / 抛出滑行 | 1.750 / 3.022 | 1.750 / 3.028 |

## 边界

- [接管模块](../../../../3rd/jolt_adapter/replace_drops.hpp) 在外层步前复用 Shadow 初始采集，仅接收发射状态。
  每个预测入口临时设为静态并停用，清旧碰撞算法、保留代理和过滤。只接受静止的地形候选。
  Bullet 仍执行世界级操作，包括重力施加和清力；不支持中途重新控制、换形或删除目标。
- 每次原积分返回后推进 Jolt 一个子步，先验证整批输出，再恢复动态标志并写入速度、变换、
  插值、激活状态和 AABB。外层返回前再次提交 MotionState，未验证渲染插值或所有即时查询。
- 650 条接触仅按对象对、点、法向记录，**未派发游戏 Lua 碰撞回调**。
  未建模静态网格，不保证穿越非平面地形时的行为。诊断失败直接终止一次性进程，不补跑。
- `builds/replace-drops-v1`、`v2` 均在首步写回前触发保护（退出 191），第二轮定位到全世界零约束假设。
  v3 首步读到 32 条约束，逐条排除连接目标的约束后通过。全世界接管前需要单独处理这些约束。

## 复现

使用新目录。宿主库 SHA256 `6c96f6f345dcd8eba695d7a59286f97cc640f6bbdda6a2451f44cc46306d8653`。
快照、模块与原始日志摘要见 [summary.json](summary.json)。

```sh
python3.12 -B tests/jolt/tools/build_capture.py builds/jolt-replace-v3 --replace-drops builds/jolt-proto-fetch/libdj_backend.dylib
ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/capture_drops.py --observe \
  --stock-module builds/jolt-replace-v3/libbullet282_stock.so \
  --snapshot builds/fixture-v2/auto1060/world.snapshot --fixed-spawn=-16,-16 \
  --menu-timeout 60 --output builds/replace-drops-v3
python3.12 -B tests/jolt/tools/check_replace.py builds/replace-drops-v3
```
