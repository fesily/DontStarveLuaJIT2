# Jolt 接管路径分段计时

2026-12-19，macOS 托管 Android DST 2.3.1，1504 原点场景，C100，
自适应预算、稀疏订阅、玩家保护、测试夹具禁止投石机弹丸休眠。
以下均为外层 step 墙钟按实际子步数归一化，单位 us/子步。不是线程 CPU，
也不是逻辑 tick 或整帧。Jolt Update 包括碰撞检测、求解、接触监听和等待任务。

## 长测原始计数

复用 [AWAKE_CLEAN](AWAKE_CLEAN.md) 两局 Jolt `summary.json`，没有额外分段探针。
每窗 `physics.*_us_mean` 按 `substeps` 加权。接管后原 hook 名不再代表
Bullet 原算法：predict 是输入扫描，collision/islands 是清理检查与外力，
solve 是整个后端调用，integrate 是 commit。其余为 step 减以上五项，
含 MotionState、游戏钩子和步末派发等，不是纯适配开销。

| 局/区间 | 子步 | step | 扫描 | 清理 | 外力检查 | 后端 | commit | 其余 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| R1 全 |36000|2191.07|189.90|0.50|7.10|853.34|615.79|524.44|
| R1 前 |18000|2448.64|203.88|0.53|7.50|988.62|641.81|606.30|
| R1 后 |18000|1933.50|175.93|0.47|6.71|718.07|589.77|442.57|
| R2 全 |36001|2168.00|180.15|0.49|6.75|869.79|589.54|521.28|
| R2 前 |18000|2395.19|188.35|0.52|6.82|1014.03|589.22|596.26|
| R2 后 |18001|1940.83|171.95|0.46|6.68|725.57|589.86|446.31|

两局测量期分别有 69554326、71148710 个物理接触点，但派发数均为 0。
此场景不支持估计有订阅时的回调成本。不能据此说引擎内部接触处理免费。

## 短测复现

以下是第二版历史命令。复跑请换新目录；当前 `--multi-phases` 已含第三版探针。
默认预热 180 ticks，连续两窗。只改构建副本，不改 Bullet 源码。

```sh
python3.12 -B tests/jolt/tools/build_capture.py builds/jolt-phases-mod-v2 \
  --multi-phases builds/jolt-c100-v1/libdj_backend.dylib
env ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/phases-smoke-20261219-b --module builds/jolt-phases-mod-v2/libbullet282_stock.so \
  --host builds/jolt-c100-v1/libdj_backend.dylib --measurement-only --protect-player \
  --awake-rocks --ticks 600 --span 300 --timeout 240
python3.12 -B tests/jolt/tools/adapter_phases.py builds/phases-smoke-20261219-b
```

`JPHASES` 在世界窗口内累计，宿主 DJTiming 以 us 记录，其余以 ns 记录。
`JOUTER` 包括无子步分支的 MotionState 同步。解析器校验世界、外层调用、
子步覆盖及子项不超过父项（父计数按窗截断到 us）。宿主输入含命令转换及应用，
输出含收集、提取、合并和打包。write_aabb 是速度、位姿、激活状态和
`updateSingleAabb` 的整段循环，并未独立测量 AABB。

第一版 `builds/phases-smoke-20261219-a` 未拆外层。1200 子步均值 2796.07，
Update 1398.85，write_aabb 470.72，外层扣除派发后 600.69。两窗有效，
输入未变，无异常，测后退出超时 -9。第二版增加外层分段，不能把两局当作
同一负载的性能 A/B，也不能用短测比例推算整局节省。

## 第二版结果

模块 SHA-256 `37de1b0c0c9a983ab438c5b826d5aaddd77a85b8a84287cba67064078dcf8659`。
宿主与 AWAKE_CLEAN 相同。`awake_rock_guid=129336`，JCTX 3，两窗分别
601、600 子步，均 363 次外层调用。`validated_measurement`、`validated_windows`、
`inputs_unchanged`、`host_mapped` 均为真，无异常，测后退出超时 -9。
3357325 个物理接触点，零派发。下列为 1201 子步加权，含探针自身开销。

| 阶段 | us/子步 | step 占比 |
|---|---:|---:|
| 总 step |2528.676|100%|
| 输入扫描 |187.868|7.43%|
| 清理和外力检查 |6.947|0.27%|
| 宿主输入 |63.270|2.50%|
| PhysicsSystem::Update |1075.328|42.53%|
| 宿主输出 |38.164|1.51%|
| 后端其余 |2.786|0.11%|
| 输出检查 |9.097|0.36%|
| 刚体写回及 AABB |485.437|19.20%|
| 重叠对 |12.721|0.50%|
| 保存基线 |24.352|0.96%|
| 空队列入队检查及步末派发、回收 |0.594|0.02%|
| commit 其余 |0.629|0.02%|
| MotionState 同步 |564.811|22.34%|
| 前后 tick 回调 |0.319|0.01%|
| 激活更新、预测接触、actions |26.015|1.03%|
| 外层其余 |30.340|1.20%|

MotionState 包含插值和游戏 setter，按子步分摊而非单次同步均值。
两条写回路径合计 1050.248 us/子步，接近 Update，但并非都能省掉。
建议在适配层先统计实际未变的动态刚体与代理，验证查询、休眠/唤醒、
形状变化及传送后再试跳过冗余代理更新。保持游戏同步与通知顺序不变。

## 第三版：精确边界实验

沿用上面的宿主、场景和参数，串行运行。`--multi-phases` 对照局使用
`builds/jolt-phases-mod-v3`，输出 `builds/phases-smoke-20261219-c`；
`--multi-phases-skip` 实验局用 `builds/jolt-phases-skip-v3`，输出
`builds/phases-smoke-20261219-d`。默认 `--multi` 不拆循环、不判断或跳过代理。

两组均先写回所有动态刚体，再按原顺序处理代理，之后照常计算重叠对、
保存基线、同步 MotionState。`JAABB` 记录两段 ns 与计数。对动态刚体，
Bullet 2.82 的 `setCenterOfMassTransform` 刚刚同时设置了世界和插值变换，
因此只需用当前形状算一次 AABB，加上 `gContactBreakingThreshold`，
和当前代理 `getAabb` 的六个坐标精确比较；超大或无效边界走原路径。
只在实验局相等时省去 `updateSingleAabb`。不依赖前一帧位置或缓存的代理指针。
检查本身计入代理段，未跳过时 Bullet 会再算边界；两段循环也改变了缓存局部性，
不能用第二版减第三版来估计净节省。

对照局共写回 1419345 次，332053 次相等（23.39%）。203978 次休眠中
304 次边界不等；活动时有 128379 次边界相等。仅看休眠标记会漏更新。
边界相等也不保证宽相内部行为相同，例如 DBVT 的 `setAabb` 还维护阶段列表。
本实验不验证宽相内部状态、过滤变化或查询结果等价。

| 指标（耗时为 us/子步） | 全更新 c | 精确跳过 d |
|---|---:|---:|
| 子步 |1201|1200|
| 写回次数 |1419345|1417837|
| 精确相等 / 跳过 |332053 / 0|329350 / 329350|
| 物理点 / 派发 |3389642 / 0|3544020 / 0|
| 刚体属性写回及暂存 |29.603|31.681|
| 代理含检查 |426.677|570.156|
| 代理分窗 |440.264 / 413.112|558.532 / 581.780|
| 重叠对 |10.987|17.423|
| Jolt Update |1100.749|1416.026|
| MotionState 同步 |590.346|565.076|
| 总 step |2526.759|3000.378|

两局 Lua 5.1 / LuaJIT 2.1.ROLLING，jit.status() false，JCTX 3。
`validated_measurement`、`validated_windows`、`inputs_unchanged`、`host_mapped`
均真；两局测后均 `game-quit-timeout`，夹具 SIGKILL (-9)，CLI 退出 1。
模块 SHA-256 按 c、d 排列，完整环境见各目录 `summary.json`：

- `8295d9c0269922cd5bd990fe3f1e0026eab495fd757c4956fa3cd3b05050674e`
- `8c8675a1f410cd58a26703a1eef086227eb6c57fd049c6b6c6bca586617eb163`

实验局跳过 23.23%，代理段却增加 33.63%，Jolt Update 同时增加 28.64%。
每组只有一个进程，接触量也不同，不能归因于策略或调度。没有正收益证据，
不启用。后续如需辨别因果，优先同进程分块交叉测，切换后留出宽相树过渡期；
单独记录移动代理的实际树更新与配对成本，不能按跳过比例线性折算耗时。
