# DST 进程内压力 Shadow

2026-12-18，Apple M4，Mac.apk 托管 Android DST 2.3.1。两个场景各一次，
stock 诊断模块，Jolt 线程预算 4。原生后端 SHA256
`6c96f6f345dcd8eba695d7a59286f97cc640f6bbdda6a2451f44cc46306d8653`。
模块、快照、日志哈希和首步明细见 [summary.json](summary.json)。

| 场景 | 预热/测量 tick | 外层步/实际子步 | Jolt 刚体 | 排除静态网格 | 新增/移除（不含首步） | 最高速度 |
|---|---:|---:|---:|---:|---:|---:|
| 1504 持续战斗 | 180/300 | 300/600 | 1517–1521 | 48 | 406/402 | 21.75 |
| 1060 冷热突发 | 60/150 | 242/301 | 1190–1430 | 43 | 544/663 | 21.32 |

两轮均完成，游戏场景对象无缺失。每次外层步结束校验输出数量、句柄、有限位置和速度，
动态体速度 <200、坐标绝对值 <1024、原点 Y 不低于 -2。所有子步的 Bullet
接触记录均未发现网格接触。1060 的 150 tick 并非恰好 300 子步，按实际 predict
计数推进。两轮均记录销毁完成，随后由夹具 kill（-9），未测试游戏正常退出。

## 成本

单位为微秒。排除首次批量建体的整个外层调用，其余调用总耗时除以实际子步数。

| 场景 | 子步 | 扫描和基准保存 | 命令转换及应用 | Jolt Update | 输出提取、合并及封装 | 扫描 + 后端实测 |
|---|---:|---:|---:|---:|---:|---:|
| 1504 | 598 | 56.66 | 41.18 | 741.95 | 119.31 | 960.57 |
| 1060 | 300 | 82.02 | 31.53 | 249.92 | 61.88 | 428.69 |

首调用扫描加后端分别为 6.76 ms（2 子步）和 2.80 ms（1 子步），不含加载库和创建世界。
总列含调用杂项，不含原 Bullet、诊断校验、日志、实际游戏写回及 Lua 派发。
两个引擎串行，Bullet 还带接触诊断，不能从本轮推导替换加速比。

## 边界

仅在外层步前比较上次 Bullet 步后基准，传入新增、移除、传送、分轴速度、双阻尼
及过滤变更。两轮均无原地过滤变更。每个窗口最多 8191 次创建，UID 和对象地址联合识别，
不复用槽。假定同一对象形状、质量和材质不变；不捕获同值写入、外力、独立唤醒或
步内脚本修改。未覆盖网格查询。Bullet 独占游戏写回和回调，尚不能直接开启 Replace。

## 复现

先按适配层说明构建 Release 后端。使用新目录，串行运行：

```sh
python3.12 -B tests/jolt/tools/build_capture.py builds/jolt-live-v1 --live builds/jolt-proto-fetch/libdj_backend.dylib
export ORCA_BACKGROUND_LAUNCH=1
python3.12 -B tests/android/stress_ab.py --arms stock --stock-module builds/jolt-live-v1/libbullet282_stock.so \
  --scene 1504 --snapshot builds/fixture-v2/world --fixed-spawn 0,0 --warmup-ticks 180 --ticks 300 \
  --menu-timeout 60 --output builds/live1504-v1
python3.12 -B tests/android/stress_ab.py --arms stock --stock-module builds/jolt-live-v1/libbullet282_stock.so \
  --scene 1060 --snapshot builds/fixture-v2/auto1060/world.snapshot --fixed-spawn=-16,-16 \
  --warmup-ticks 60 --ticks 150 --menu-timeout 60 --output builds/live1060-v1
python3.12 -B tests/jolt/tools/check_live.py builds/live1504-v1 builds/live1060-v1
```
