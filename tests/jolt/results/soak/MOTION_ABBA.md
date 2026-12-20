# 同一外层物理调用内合并 MotionState

2026-12-19，macOS 托管 Android DST 2.3.1，1504 原点场景、种子 123456、
预热 180 ticks、玩家保护、弹丸实体唤醒。使用 C100、自适应预算、稀疏事件。
依据[逐体统计](MOTION_COUNTS.md)，测试减少游戏 setter 次数，不改变解算子步数。

## 边界

同进程 ABBA 两轮，目标世界连续冻结 Bullet 动态宽相八窗，只在最后恢复并做正控。
两组共用带计数的活跃刚体遍历。A 每次调用原 `synchronizeSingleMotionState`；
B 中间同步按原公式计算并暂存完整插值变换。下一次同步时检查数组长度、当前
指针、MotionState 及代理 UID。若有新值则覆盖，若不再活跃则按数组顺序补写
上次变换。遇到待提交对象身份失配直接停止，不通过旧指针访问已移除对象。
不支持全对象同步模式。没有跨外层调用缓存，末次同步仍在清力前，碰撞派发在清力后。

`JMAB` 分窗校验零步加末次同步等于外层调用数、中间加末次同步等于子步数，
以及 B 组中间写回数等于覆盖数加补写数。同步计时含遍历、暂存、检查和 setter，
已计入整个物理步。按实际子步加权，TPS 用总 tick 除以各窗墙钟间隔之和。
不同窗实际外层调用频率可变，组间 setter 差值不等于 B 自身的覆盖数。

## 弹丸行为

`builds/motion-abba-life-20261219-a`，8 × 100 ticks，开启 `--life-probe`。

| 组 | 子步 | 发射 | 命中 | 平均命中 ticks | 窗末活跃且 ≥150 ticks |
|---|---:|---:|---:|---:|---:|
| A |801|145|146|22.788|0|
| B |799|144|144|22.931|0|

命中按 Hit 所在窗归组，包含跨窗及预热发射，不是同批命中率。B 中间写回
252046 次，覆盖 251199，补写 847。同步 483.743 → 388.253 us/子步，
物理步 1945.295 → 1845.748 us，墙钟 TPS 26.609 → 26.120。仅作行为诊断。
未直接观测每个移动通知，未覆盖订阅回调、船只或地形切换。

## 关闭生命周期探针

`builds/motion-abba-clean-20261219-a`，8 × 150 ticks。保留同步计时、计数和冻结保护。
耗时为 us/实际子步，setter 变化也按子步归一化。

| 组 | 子步 | 外层调用 | setter 总数 | 同步 | 物理步 | 后端调用 | 墙钟 TPS |
|---|---:|---:|---:|---:|---:|---:|---:|
| A |1198|725|1209053|545.821|2322.447|1445.205|26.064|
| B |1201|733|737147|390.713|2132.649|1430.588|25.940|

B 的 470140 次中间写回中覆盖 468230 次、补写 1910 次。相比 A，每子步
setter -39.18%，同步 -28.42%，物理步 -8.17%，后端调用 -1.01%。
同步直接省 155.108 us，不能将整步差额 189.798 us 全归给同步。
两轮同步分别 -27.34%、-29.52%，物理步 -6.77%、-9.64%，
TPS +1.61%、-2.54%，合计 -0.48%。同进程短窗支持减少同步开销，未证实整帧提速。
不能直接与此前单独冻结宽相的比例相加。

两局均为 Lua 5.1 / LuaJIT 2.1.ROLLING，jit.status() false。测量、实体完整、
宿主、输入、冻结恢复和计数检查通过；没有零子步调用或测量期碰撞通知。
两局测后均 `game-quit-timeout`，SIGKILL (-9)，CLI 1。默认 `--multi` 未启用。

## 复现

模块 SHA-256 `8b51fd72efa0fae8e1f9a11fc408bf665fa868cea1421efc7355b3d8979602b3`。
使用新目录。行为局改为 `--ticks 800 --span 100 --life-probe`。

```sh
python3.12 -B tests/jolt/tools/build_capture.py builds/jolt-motion-abba-v1 \
  --multi-motion-abba builds/jolt-c100-v1/libdj_backend.dylib
env ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/motion-abba-clean-20261219-a --module builds/jolt-motion-abba-v1/libbullet282_stock.so \
  --host builds/jolt-c100-v1/libdj_backend.dylib --measurement-only --protect-player \
  --awake-rocks --ticks 1200 --span 150 --timeout 240
python3.12 -B tests/jolt/tools/motion_abba.py builds/motion-abba-clean-20261219-a
```
