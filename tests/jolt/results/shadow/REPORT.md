# DST 进程内 Jolt Shadow：小物体

2026-12-18，Apple M4，Mac.apk 托管 Android DST 2.3.1，非真机。
同一进程内，Android stock 诊断模块通过 shim 加载原生 `libdj_backend.dylib`
（SHA256 `fb8205eeff783fbbcfcd637ff81e5497ee7d4e0bc50647fe576081c7dc5d17d6`）。
模块、快照和日志摘要见 [summary.json](summary.json)。

首个外层步之前，从 245 个对象中读取 8 个 group=1024、mask=32 的胶囊
和一个地面，排除 236 个对象。仅首次创建时同步；随后在每次 Bullet 返回后
按实际 predict 次数独立推进 Jolt，不做轨迹修正。只读 Jolt 输出，游戏写回、
查询和 Lua 回调仍由 Bullet 负责。线程预算 4，未测实际并行度。双引擎串行
执行并记录明细，不能用本轮耗时推断替换收益。

## 结果

240 个 1/60 秒子步，每个引擎 1920 个位置样本；Jolt 返回 650 条接触
记录（含持续接触），8 个物体均存活，全部通过 `drops.verify`。
Bullet 取正冲量、Jolt 取接触记录作为触地信号，八例首次触地子步均相同。

| 行为 | Bullet | Jolt |
|---|---:|---:|
| 0.5 高回弹 | 0.042 | 0.042 |
| 2 高回弹 | 0.131 | 0.055 |
| 6 高回弹 | 0.378 | 0.235 |
| 零弹性回弹 | 0 | 0 |
| 平地滑行 | 1.750 | 1.750 |
| 抛出滑行 | 3.022 | 3.028 |

最大回弹差 0.143，小于胶囊半径 0.2。两个用例 Jolt 最终原点低于地面
约 0.02。此处只验证固定成员、无后续外部输入的子世界；尚未覆盖运行中
增删、网格、查询或游戏接管。下一轮先验证 1504/1060 的动态输入和稳定性。

首轮 `builds/jolt-shadow-run-v1` 前端等待 90 秒超时，无 Shadow 入口记录；
同模块重试 `builds/jolt-shadow-run-v2` 成功。两次均由夹具主动 kill
（退出码 -9），成功轮已在测量窗口内记录 `JSHADOW_DONE`，未验证正常退出。

## 复现

先按适配层说明构建 dylib，保持路径和文件不变，使用新的输出目录：

```sh
python3.12 -B tests/jolt/tools/build_capture.py builds/jolt-shadow-v1 \
  --shadow builds/jolt-proto-fetch/libdj_backend.dylib
ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/capture_drops.py \
  --stock-module builds/jolt-shadow-v1/libbullet282_stock.so \
  --snapshot builds/fixture-v2/auto1060/world.snapshot \
  --fixed-spawn=-16,-16 --menu-timeout 60 --output builds/jolt-shadow-run-v2
python3.12 -B tests/jolt/tools/check_shadow.py builds/jolt-shadow-run-v2
```
