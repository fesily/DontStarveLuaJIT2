# 主世界加载期接管与槽位复用

macOS arm64 托管 Android 2.3.1 Mac.apk，沿用 [地形实验](../terrain/REPORT.md)
的 auto1060 快照、固定出生点及宿主。每种模式一个独立进程，均通过夹具检查，
最后按约定强制结束（-9）。本轮验证行为，不比较性能。

## 世界边界

`--audit-world` 在外层 step 的测量判断前采样。该轮记录到三个世界地址和两个线程。
一条线程先推进一个仅含地面的世界，之后换成游戏世界；另一条线程在测量期间
仍推进仅含地面的世界 212 次。游戏世界测量前首次出现动态体时有 145 个对象、
101 个动态体、0 条约束。不同进程的初始动态体数不同，不能按数量精确匹配。

`--world-shadow` 和 `--world-events` 复用夹具的 `world_body_count > 0`
门槛，在外层选择第一个符合条件的世界，绑定线程和地址。辅助世界继续走 Bullet。
测量起点只重置夹具统计，不重建宿主；`JWORLD_WINDOW` 记录之前的外层调用、
固定子步、适配器轮次和原生通知数。测量结束才释放宿主。
第二个有动态体的世界会记录 `JWORLD_ERROR`，整轮判失败。此策略只适用于
当前夹具，不识别地址复用，不代表支持世界切换、退出再加载或正常析构。

## 结果

Lua 每 tick 替换 112 个小物体，共 80 批、8960 个，同时执行岸线、移动船与货物测试。
下表为全世界累计值。Shadow 的 Lua 行为由 Bullet 驱动。

| 模式 | 测量前子步 | 总创建 | 总销毁 | 复用 | 槽位高水位 | 结束存活 |
|---|---:|---:|---:|---:|---:|---:|
| 只在测量期接管 | 0 | 9211 | 9031 | 8740 | 471 | 180 |
| 加载期 Shadow | 32 | 9271 | 9090 | 8799 | 472 | 181 |
| 加载期接管 | 29 | 9275 | 9094 | 8803 | 472 | 181 |

每次分配递增代次，绑定命令携带伙伴的实际代次。先解绑再销毁，销毁提交且
外层通知派发完成才回收。槽 0 保留，8191 个可用槽须包含待销毁和待回收对象。
本轮验证累计创建超过容量，不是 8960 个同时在线，也没有主动注入过期回调。

接管轮从第一个子步开始上传 43 个网格共 16764 面，之后不再上传。前 3 步有
32 对尚未绑定的船体与船沿，第 4 步绑定。最大约束间距 0.008893，移动船
末次采样位移 -1.214，货物命中新船沿一次。岸线两侧球极值 28.535、29.465，
各收到 29 次 Lua 侧向通知，对照球穿过墙面，8 个原始小物体全部存活。

接管轮共 269 子步（串行预算 264、并行预算 5）。测量前 24 次外层调用
派发 82500 条原生通知，测量期另有 20803 条。这不是 Lua 调用数。
Shadow 首次外层调用也有 30997 个接触点。尚未逐对归因，不能断定均来自船只。
队列上限是每次外层调用 65536 条；加载时若合并多个高接触子步仍有溢出风险。
下一步应记录峰值与对象组分布，核对原 Bullet 加载期通知，再决定如何处理。

## 复现

在仓库根目录执行，`mode` 分别取 `shadow` 和 `events`，串行运行。

```sh
mode=shadow
python3.12 -B tests/jolt/tools/build_capture.py "builds/world-start-$mode-mod-v2" \
  "--world-$mode" builds/jolt-terrain-v1/libdj_backend.dylib
ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/capture_drops.py \
  --churn --boats --cargo --sail --shore \
  --stock-module "builds/world-start-$mode-mod-v2/libbullet282_stock.so" \
  --snapshot builds/fixture-v2/auto1060/world.snapshot --fixed-spawn=-16,-16 \
  --menu-timeout 60 --output "builds/world-start-$mode-run-v2"
python3.12 -B tests/jolt/tools/check_terrain.py "$mode" \
  "builds/world-start-$mode-run-v2/logs/stock-round0.log" --world-churn
```

原始证据在 `builds/world-{audit,events,start-shadow,start-events}-run-v1/`
下的 `android_stress_results.json` 和 `logs/stock-round0.log`。
只读审计不加 `--churn`；仅测量期接管使用 `--terrain-events`。
对应模块 SHA256 按上述顺序：

```text
e19336b6d984bc36044a616a5caae3c25e9f1f915ecd7576c59fb55800303779
ddd45803e32ed267ba4ddfea4fe14935df2a2e17fa5fb41f7552bd97fb07ecb6
fba7b88f74fde5f22f4fe782d1b97f7b8bd2976c413e4f95470d8bc6b6e262bb
29db2f8bf1390ad1a033122df82e6b19e1a175aed119da2b3d380d005bf2b3c1
```
