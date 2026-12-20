# Bullet 动态宽相刷新试停

2026-12-19，macOS 托管 Android DST 2.3.1，1504 原点场景，种子 123456，
预热 180 ticks，玩家保护、弹丸实体保持唤醒，C100、自适应预算、稀疏通知。
Lua 5.1 / LuaJIT 2.1.ROLLING，jit.status() false。依据
[二进制审计](BROADPHASE_BINARY_AUDIT.md) 做诊断实验，默认 `--multi` 未改变。

## 边界

每进程按 150 ticks 一窗，A 正常、B 试停，顺序 ABBA。仅在测量线程
`track_world` 选中世界的首个外层 step 开始切换，不按创建顺序猜角色。
先确认预热期间该世界实际调用过 DBVT、宽相地址未变、没有残留流形或原本已启用延迟碰撞。
B 置 `m_deferedcollide=true`，跳过 commit 的 `updateSingleAabb` 和
`calculateOverlappingPairs`，保留位姿、速度、激活、MotionState、代理增删、UID、
过滤和清理。保留 CCD 拒绝条件；意外世界查询、DBVT 查询或配对入口触发停止。

每个 B 窗结束后刷新当前动态对象，再执行一次延迟配对并恢复原模式。
两个连续 B 之间也恢复。此过程不重置代理或保证缓存精确等价；
正控只验证调用路径，未比较命中结果。`lead`（Lua 开窗到首步）、
`restore` 和 `control` 不计入该世界 `window` 调用计数。step 按实际子步加权，
不含窗末恢复；墙钟 TPS 使用 `SOAK_BEGIN/END` 观察间隔，含恢复、日志和检查。
移除时间包围 `btCollisionWorld::removeCollisionObject`，不是单独的树删除。

## 完整探针

`builds/freeze-audit-20261219-a` 保留首版失败证据：游戏四窗有效，但第三窗
有 4 次 `collideTV`，未通过独立冻结校验。首版混入了首步之前的数据，
不能逐次追溯这 4 次调用。第二版单列 `lead` 后重跑，未放宽冻结期零遍历条件。

`builds/freeze-audit-20261219-b`，模块 `builds/jolt-freeze-audit-v2`，
SHA-256 `66d3e5a75d4aced979dcd7e3781c13d5147696777a294f99157a0dcccc4b10f8`。
监测 DBVT 源文件内调用点，不覆盖其他编译单元的内联访问。

| 窗 | 子步 | setAabb | collideTV | collideTTpersistentStack | insert / remove | 恢复对象 / ms |
|---|---:|---:|---:|---:|---:|---:|
| A1 |300|353713|1258|176316|629 / 664|0|
| B2 |301|0|0|0|617 / 580|1202 / 0.977|
| B3 |300|0|0|0|521 / 557|1166 / 0.759|
| A4 |300|356360|1518|173770|759 / 739|0|

测量世界 JCTX 3 的 B2、B3 首步前各有一次插入和两次 `collideTV`。
JCTX 1 四窗仍分别执行 300、301、300、300 次配对。目标世界各窗恢复后
射线与范围正控均通过。A/B 的 step 为 2382.458 / 1936.065 us，
commit 为 471.367 / 72.241 us。逐体原子计数主要增加 A 的成本，不作最终估计。

## 低开销交叉测量

`builds/freeze-abba-20261219-a`，模块 SHA-256
`c62b67cab14be4be90be59b07aa49d692f7add893717aac4c05e07054d30f618`。
同一进程 8 窗，物理墙钟 us/子步，移除为 us/对象。两组均使用 Jolt。

| 组 | 子步 | step | commit | 后端调用 | 移除 | 物理点 | 墙钟 TPS |
|---|---:|---:|---:|---:|---:|---:|---:|
| A 正常 |1199|2392.324|459.092|1174.164|10.404|3447711|25.904|
| B 试停 |1201|2064.830|79.201|1230.251|10.186|3458119|26.132|

两轮 step 分别 -15.37%、-12.01%，合计 -13.69%。commit 省 379.891 us，
后端调用反而多 56.087 us，第 6 窗后端达到 1342.11 us。未见短窗移除均值上升。
四次恢复 0.728、0.940、1.301、0.744 ms。JCTX 1 全程照常配对。
两轮 TPS 分别 25.683 到 26.468、26.129 到 25.804，合计 +0.88%，
不能确认整帧提速。仅一进程、每次冻结 150 ticks，窗口间有恢复和树状态延续，
不能推断长期缓存成本或持续冻结安全性。零游戏派发，未验证订阅、船或地形切换。

三局均通过夹具测量、窗口、输入未变和宿主映射检查；首版另有上述计数失败。
测后均 `game-quit-timeout`，夹具 SIGKILL (-9)，CLI 退出 1。未正常退出。
下一步应测连续冻结的缓存大小、移除成本及多进程重复整帧表现，暂不删除代理容器。

## 复现

使用新目录。完整探针用 `--multi-freeze-audit`、600 ticks；
低开销版去掉逐体 `updateSingleAabb`、`setAabb` 和内部树调用点探针，
保留查询保护、代理生命周期、移除计时和每窗正控。

```sh
python3.12 -B tests/jolt/tools/build_capture.py builds/jolt-freeze-v2 \
  --multi-freeze builds/jolt-c100-v1/libdj_backend.dylib
env ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/freeze-abba-20261219-a --module builds/jolt-freeze-v2/libbullet282_stock.so \
  --host builds/jolt-c100-v1/libdj_backend.dylib --measurement-only --protect-player \
  --awake-rocks --ticks 1200 --span 150 --timeout 240
python3.12 -B tests/jolt/tools/freeze_counts.py builds/freeze-abba-20261219-a
```

## 六窗持续冻结

`--multi-freeze-long` 是专用六窗夹具，只允许同一测量世界。首窗首步起冻结，
窗间增删计入下一窗，前五窗不解冻也不执行查询正控。每窗记录恢复前的
Bullet 配对缓存条数（不是 Jolt 接触数），仅第六窗结束后恢复、正控。
不足六窗没有恢复保证，超过六窗拒绝；不可用于普通游戏。校验器单列
`validated_windows` 和每窗缺失实体，测量有效不等于实体完整。

```sh
python3.12 -B tests/jolt/tools/build_capture.py builds/jolt-freeze-long-v1 \
  --multi-freeze-long builds/jolt-c100-v1/libdj_backend.dylib
env ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/freeze-long-smoke-20261219-a --module builds/jolt-freeze-long-v1/libbullet282_stock.so \
  --host builds/jolt-c100-v1/libdj_backend.dylib --measurement-only --protect-player \
  --awake-rocks --ticks 300 --span 50 --timeout 240
python3.12 -B tests/jolt/tools/freeze_counts.py --continuous builds/freeze-long-smoke-20261219-a
```

模块 SHA-256 `c68ecfcb1a83b19f53b0b66ca409df056cd3789d6f7ee5f7a2dba337d3224463`。
短测 601 子步，缓存 4885、4834、4805、4774、4757、4750。代理新增 1255、
移除 1254，移除均值 9.960 us。末窗补刷 1201 个动态对象，耗时 0.944 ms。
step 2059.549 us/子步，commit 80.336 us/子步，无同期对照。测量、实体完整、
输入和宿主检查通过，测后 `game-quit-timeout`，进程 -9，CLI 1。

### 18000 ticks 长测

`builds/freeze-long-20261219-a`，与短测同模块、同宿主，改为
`--ticks 18000 --span 3000 --timeout 2400`。单进程一次，连续冻结 711.25 s
（首窗开始至末窗结束的观察间隔）。`freeze_counts.py --continuous` 通过。

| 窗 | 缓存条数 | 移除数 | 移除 us/对象 | 墙钟 TPS | 原始 butterfly 缺失 |
|---|---:|---:|---:|---:|---:|
| 1 |4568|11432|9.98|25.386|0|
| 2 |4513|10331|9.88|24.507|10|
| 3 |4502|8021|10.03|25.001|155|
| 4 |4492|6285|10.51|24.974|155|
| 5 |4448|11874|9.70|25.505|155|
| 6 |4446|5676|10.62|26.568|155|

目标 JCTX 3 各窗配对调用均为零，非目标 JCTX 1 前五窗各 6000 次、末窗
6001 次。代理新增 53496、移除 53619，移除均值 10.037 us/对象，未见缓存
累积或移除成本持续攀升。末窗补刷 1032 个对象，用时 0.900 ms，查询正控通过。
测量期 RSS 831.1 至 1385.5 MiB，线程 80 至 84。

全程墙钟 TPS 25.308。36001 子步共 55.038 s，加权 step 1528.783、
commit 70.821、solve 839.082 us/子步。无同期对照，负载随时间变化，
不能与短测直接相除估算收益。`validated_measurement=true`，输入未变、
模块及宿主映射通过，无夹具异常；仅原始 butterfly 缺失导致
`validated_windows=false`。按游戏规则，黄昏蝴蝶离场正常。保留夹具原始标记，
`freeze_counts.py` 只允许原始 `butterfly` 缺失，其他实体缺失仍拒绝。
测后退出超时，SIGKILL (-9)，CLI 1。
