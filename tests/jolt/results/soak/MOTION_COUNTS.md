# 持续冻结下的 MotionState 写回

2026-12-19，沿用 [六窗持续冻结](FREEZE_ABBA.md) 的 1504 场景、C100 宿主和
弹丸唤醒夹具。macOS 托管 Android DST 2.3.1，Lua 5.1 / LuaJIT 2.1.ROLLING，
jit.status() false。单进程 900 ticks，预热 180 ticks。仅构建副本插桩，
未合并、延后或跳过任何位置同步。通用 `--multi` 不变。

## 覆盖

`JWRITES` 统计 Jolt commit 写入动态刚体的次数，共 2126008 次。
`JMOTION` 在 `synchronizeSingleMotionState` 内原始虚调用前读取插值结果，
不是 `SetPosition` 或 `OnEntityMoved` 的执行计数。每窗分别校验
零子步同步数 + 末次同步数 = stepSimulation 调用数、
中间同步数 + 末次同步数 = 子步数。外层调用不是逻辑帧。

| 同步位置 | 同步次数 | setter | 无相邻样本 | XYZ 完全相同 | 非零位移 ≤ 0.0001 |
|---|---:|---:|---:|---:|---:|
| 零子步 |0|0|0|0|0|
| 中间子步 |746|750450|4705|86263|2624|
| 末子步（含单步） |1054|1056337|3544|117908|3410|
| 总计 |1800|1806787|8249|204171|6034|

全部 setter 对应活跃刚体。按世界、代理 UID、刚体身份、适配槽代次和
MotionState 指针匹配相邻测量同步，仅比较传入的位置，不比较旋转或游戏当前状态。
无相邻记录不计为重复。完全相同占全部调用 11.30%，再容忍 0.0001 距离仅增加
0.33 个百分点。同一外层调用内完全相同 84554 次，占全部 4.68%。

中间写回占 41.54%。其中 746811 次（99.52%）在同次外层调用的下一次同步
仍有匹配写回，但只有 84554 次位置相同。另有 3639 次未见相邻匹配，
不能假定末次遍历活跃列表天然覆盖它们。下一实验应先区分休眠、移除和身份变化，
保留最后一次有效输出，核对中间移动通知、投射物命中与回调读取时序。
不要把 41.54% 当成可直接删除的调用或耗时收益。

测量、场景、宿主、输入及冻结校验通过。第 3、6 窗墙钟 TPS 18.411、10.599，
其余 24.508 至 26.460。保留所有窗口，逐体探针及进程波动下不作性能对比。
测后 `game-quit-timeout`，SIGKILL (-9)，CLI 1。

## 复现

模块 SHA-256 `00a993b3a348b40c0dd2a4e4161a1dfc5c3548427f8d09b8cbdfb468c93b14f7`。
重跑需换新目录。

```sh
python3.12 -B tests/jolt/tools/build_capture.py builds/jolt-motion-v1 \
  --multi-motion builds/jolt-c100-v1/libdj_backend.dylib
env ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/motion-freeze-20261219-a --module builds/jolt-motion-v1/libbullet282_stock.so \
  --host builds/jolt-c100-v1/libdj_backend.dylib --measurement-only --protect-player \
  --awake-rocks --ticks 900 --span 150 --timeout 240
python3.12 -B tests/jolt/tools/motion_counts.py builds/motion-freeze-20261219-a
```
