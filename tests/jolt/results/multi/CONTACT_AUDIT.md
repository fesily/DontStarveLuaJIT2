# 碰撞订阅：同一接触流旁路核对

2026-12-18，沿用[区块实验](BLOCKS.md)的 Apple M4 托管 Android 游戏、自带 Lua、
Release 宿主、1504 快照及固定出生点。两局各预热 180 ticks、观测 300 ticks。
全量派发，自动线程预算。每局仅检查夹具选中的世界，三个检查点均存活 1504；
夹具主动结束进程（-9）。本轮有逐事件诊断，不用于性能比较。

| 窗口 | 全量事件 | 预计过滤 | 进入 OnPhysicsCollision | 预计漏报 | 采集至派发标志变化 |
|---|---:|---:|---:|---:|---:|
| [步间变更](contact-audit.json) | 1,701,790 | 1,484,654 (87.24%) | 179,756 | 0 | 0 |
| [另加派发中注册](contact-late.json) | 1,720,764 | 1,502,174 (87.30%) | 181,279 | 47 | 47 |

每局给前 64 个压力实体注册计数函数，分别收到 188844、195672 次调用。
一次 Lua 入口可调用两方函数，不能直接拿这两个数与入口次数比较。
另用两个半径 0.25 的库存物理球重复接触。第一局按阶段计数如下；
两局均验证非订阅方静默、订阅方有调用、双边次数相等和替换后旧函数静默。

| 阶段 | 无 | A | B | 双方 | 清除 | 重订 A | 换函数 | 清除 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| A 原函数 | 0 | 40 | 0 | 41 | 0 | 41 | 0 | 0 |
| B | 0 | 0 | 40 | 41 | 0 | 0 | 0 | 0 |
| A 新函数 | 0 | 0 | 0 | 0 | 0 | 0 | 39 | 0 |

第二局增加一对球 C、D。每次重置时取消 C 的订阅，A/B 的回调中再为 C 注册。
共注册 50 次，C 收到 176 次回调。全窗口有 33 条事件从无人订阅变为第一方订阅，
14 条变为第二方订阅，全部进入 Lua。没有按 GUID 归因；不能把全窗口漏报数
直接当作 C 的漏报数。两局均未观察到派发前双方无标志却进入 Lua 的事件。

## 判定与限制

`JAUDIT` 按采集、派发两个时刻的掩码分桶（0 无、1 第一方、2 第二方、3 双方）。
子步入队时使用与 D 相同的槽位代次表重算判断，每条事件单独保存，保留原有顺序。
调用 `gContactProcessedCallback` 前重读两方标志。借用夹具的 `lua_pcall` 探针，
仅在所测世界同步派发线程上按 12 参数及 `OnPhysicsCollision` 函数身份计数。
总事件数与窗口派发差额对账，匹配事件数与探针对账，未匹配的 12 参数调用会使验证失败。
观测的是进入 Lua 的必要性，不验证未知原生消费者、所有 Mod 或电围栏重建。

采集时双方均未订阅且实际进入 Lua 算漏报。**严格兼容门槛未通过。**
D 和 E 都早于批量派发，改成 E 不能恢复已丢弃的事件。若要求保留批内新增订阅，
可另测保留全量队列、每条派发前才检查标志的路径；无法省掉收集和排序。
后续 `--multi` 接受这一差异并采用 D；`--multi-audit` 仍保留全量和严格判定。

## `--multi` 实际稀疏派发回归

2026-12-18，同一托管环境、游戏 Lua 和自动预算，`9e65e7d8` / Bullet `b00f8cc2`，
工作树含本地修改。以下两局使用同一个新模块，均通过 `multi_bench.read` 的预加载、
窗口、步数和存活校验。每场景仅一局，夹具主动结束（-9），不作配对性能推断。

| 场景 | 预热/观测 ticks | 子步 | 物理点 | 派发 | 过滤率 | 结束存活 |
|---|---:|---:|---:|---:|---:|---:|
| [1504 加动态订阅](default-late.json) | 180/300 | 601 | 1,726,957 | 223,126 | 87.08% | 1504 |
| 1060 常规 | 60/150 | 299 | 110,429 | 0 | 100% | 1060 |

1504 的 64 个订阅者共收到 195,877 次调用。小球八阶段依次为无、A 40、B 41、
双方各 39、无、A 41、新函数 40、无。C 在回调中注册 50 次，收到 137 次。
这里只验证重订后能收到通知，未标记每次调用所属批次；不能用另一个进程的
176 减去 137 计算漏报。1060 窗口为 1.073 ms/子步、29.62 TPS，建世界以来
队列峰值 264；窗口内无通知不等于没有碰撞或加载期无通知。

```sh
host=builds/jolt-block-v1/libdj_backend.dylib
mod=builds/jolt-default-mod-v1/libbullet282_stock.so
python3.12 -B tests/jolt/tools/build_capture.py builds/jolt-default-mod-v1 --multi "$host"
python3.12 -B tests/jolt/tools/contact_audit.py builds/jolt-default-late-v1 "$mod" "$host" --sparse --late --run
ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/android/stress_ab.py --arms stock --stock-module "$mod" \
  --scene 1060 --snapshot builds/fixture-v2/auto1060/world.snapshot --fixed-spawn=-16,-16 \
  --warmup-ticks 60 --ticks 150 --menu-timeout 60 --game-timeout 60 --output builds/jolt-default-1060-v1
```

## 运行时变更回归

2026-12-18，[1504 单局](sync-late.json)，同上环境和预热窗口，另加 `--mutate`。
两颗半径 0.25、中心相距 0.65 的库存球，5 帧后把第一颗质量改为 2、半径改为
0.5，复位并清零速度。首次接触时该球在回调内调用 `Remove()`。第 12 帧检查
`JMUTATE 0 1 0`：修改前零次，修改后一次，实体已失效。八阶段订阅检查通过，
600 子步、1,736,498 物理点、221,908 次通知，过滤 87.22%，1504 全存活。
夹具主动结束（-9）。不是性能对照，也不能从碰撞次数单独验证质量。

本局未记录 `JSKIPPED`，不证明游戏立即移除了 Bullet 对象。原生 `jolt_guest_queue`
另行强制在首条回调删除并同地址重加对象，核验旧事件跳过、换位对象继续接收。
该测试还连接真实 Jolt 验证零速度唤醒，检查半径、质量、胶囊、摩擦、恢复系数及
子形状偏移各自改变时的重建命令，以及配置稳定后不重复重建。

```sh
host=builds/jolt-block-v1/libdj_backend.dylib
mod=builds/jolt-sync-mod-v1/libbullet282_stock.so
python3.12 -B tests/jolt/tools/build_capture.py builds/jolt-sync-mod-v1 --multi "$host"
python3.12 -B tests/jolt/tools/contact_audit.py builds/jolt-sync-run-v1 "$mod" "$host" --sparse --late --mutate --run
```

## 外力与冲量回归

`dj_guest_queue` 使用 Bullet 原生 `stepSimulation`，仅替换内部子步。质量 2 的小物体从静止开始，
X 冲量 4、持续力 `(120,80,0)`，两个 1/60 秒子步后速度为 `(4,0,0)`，误差小于 `1e-5`。
单独施加向上 80 时合力为零，下一外层步停止施力后恢复下落。另验零子步清力、睡眠不因施力唤醒、
合成接触入队后由回调施力在下一步生效。ABI 测试拒绝非有限力和非单子步力命令。

[1504 游戏诊断](force-late.json)：macOS 托管 Android，原游戏 Lua，预热 180 ticks，
测量 300 ticks、425 次外层调用、601 子步。窗口内 `JFORCE 51` 是非零修正力的提交次数，
未区分外力、重力抵消或浮点差值，不能据此认定 Lua 调用了加力接口。1504 全部存活，
1,736,075 点、222,618 通知，过滤 87.18%。订阅及变更正控通过。2.696 ms/子步、
27.47 TPS 仅作单局记录，无配对性能结论；夹具测后终止进程（-9），未验证正常退出。

```sh
host=builds/jolt-force-v1/libdj_backend.dylib
mod=builds/jolt-force-mod-v1/libbullet282_stock.so
python3.12 -B tests/jolt/tools/contact_audit.py builds/jolt-force-run-v1 "$mod" "$host" --sparse --late --mutate
```

## 全量旁路复核

原始日志为各运行目录下 `logs/stock-round0.log`。从仓库根目录执行，重跑需新目录；
去掉 `--run` 只分析。`--summary 新文件名` 在漏报判定之前导出证据。
第二条运行命令在此版本预期以非零退出，因为它复现了漏报。

```sh
host=builds/jolt-block-v1/libdj_backend.dylib
mod=builds/contact-audit-mod-v1/libbullet282_stock.so
python3.12 -B tests/jolt/tools/build_capture.py builds/contact-audit-mod-v1 --multi-audit "$host"
python3.12 -B tests/jolt/tools/contact_audit.py builds/contact-audit-run-v1 "$mod" "$host" --run
python3.12 -B tests/jolt/tools/contact_audit.py builds/contact-audit-late-v1 "$mod" "$host" --run --late
```
