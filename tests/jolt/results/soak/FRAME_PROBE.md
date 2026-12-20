# 反序 Frame-probe 1504 长测与后半程阶段账本

2026-12-19，macOS 26.7.1（25G241，Mac16,10，10 核），独占串行完成两次
托管 Android DST 2.3.1 实测。顺序反转为 **先未接管 Bullet，再 Jolt C100**，
两条命令均增加 `--frame-probe`，使用各自全新输出目录。未重编、未改代码、
未使用 flight 录制；输入路径、模块与旧 `C100_GAME.md` 一致。

**这是 Lua 墙钟分区的诊断实验，不是正式性能对比。** 两臂均完成 18000 ticks、
六窗 `validated_measurement=true`、无物理/Lua 错误、输入哈希未变、每窗
`frame.zones` 完整且 `JFRAME elapsed` 的错误计数为 0；首臂 Stock 没有缺失
有效窗。两臂均因测后退出超时由夹具 `SIGKILL` 得到 `-9`，没有正常退出证据。

## 复现与证据身份

两臂均保持 `ORCA_BACKGROUND_LAUNCH=1`，驱动默认启动 `caffeinate -diu`；
均使用 `--measurement-only --protect-player --ticks 18000 --span 3000
--timeout 2400 --frame-probe`，不设 `DJ_FLIGHT_PREFIX`。执行顺序如下：

```sh
env ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/frame-stock-20261219-a --arm stock \
  --module builds/jolt-soak-stock-mod-v2/libbullet282_stock.so \
  --measurement-only --protect-player --ticks 18000 --span 3000 \
  --timeout 2400 --frame-probe

env ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/frame-jolt-20261219-a \
  --module builds/jolt-c100-mod-v1/libbullet282_stock.so \
  --host builds/jolt-c100-v1/libdj_backend.dylib \
  --measurement-only --protect-player --ticks 18000 --span 3000 \
  --timeout 2400 --frame-probe

python3.12 -B tests/jolt/tools/soak_compare.py \
  builds/frame-jolt-20261219-a builds/frame-stock-20261219-a \
  builds/frame-jolt-20261219-a/soak-compare.json
```

`soak_compare.py` 退出码 0，确认两臂共同有效窗为 1–6、`frame_probe` 均启用、
`soak_script_sha256` 相同、Jolt/Stock host 映射状态正确、快照/运行时/VM/APK/
preload/种子/原点一致、边界连续且输入未变。它给出的对比口径汇总为：

| `soak_compare.py` 聚合 | Jolt | Bullet | Jolt 相对 Bullet |
|---|---:|---:|---:|
| 共同 ticks | 18000 | 18000 | 相同 |
| `SOAK_BEGIN/END` 墙钟 s | 969.619 | 1016.745 | -4.63% |
| 墙钟 TPS | 18.564 | 17.704 | +4.86% |
| 原生子步 | 36000 | 36000 | 相同 |
| 物理 ms/子步（加权） | 2.073 | 6.035 | -65.66% |

| 输入或脚本 | SHA-256 |
|---|---|
| `builds/jolt-c100-v1/libdj_backend.dylib` | `d126f23e334d07851487c07166d4089b50a86542b0d54ebf422422bc0e458fa1` |
| `builds/jolt-c100-mod-v1/libbullet282_stock.so` | `86fd09d3618fb20615f63e2339778065bc08a3a085a0d645fafbd952502d9888` |
| `builds/jolt-soak-stock-mod-v2/libbullet282_stock.so` | `62d40ee2b6b7268559eb43fa20421ea5e66f0b426e883f6b7f681ef491363e8c` |
| `builds/fixture-v2/world` | `ae1bbb29f98477b9591efef2755ae344a73341a795ece2cedd449a1f684070e5` |
| `macapk-runtime` | `13c44561c4c1f1c90f92f8f155113774535bc736fd8b554cdc44b1b93ae30ff5` |
| DST 2.3.1 APK | `ef07f3211f74145e291475717b5b80e56750b99aca0a53d9e047a8fbc7751aa0` |
| APK 内 `libDontStarve.so` | `72d5ef2ef13b5db14041f897858762f9d7e4d1c89c144e94fd370c3a3f71f478` |
| 两臂共同 `soak_script_sha256` | `70a871469e7e1ff9ed75957f2b75edfb1ed383cb2c1c0a9ef6435bc4ed23e339` |
| `tests/jolt/tools/frame_probe.lua` | `c9fba14e74296240573f378e66a8c4df3344adf89d0b45f16fb64d08d8790269` |
| `tests/jolt/tools/soak.py` | `11cfdcf2a88dc4366b19b4a55a551d259ae1c6f3c04a262a30a4b897152323e3` |
| `tests/jolt/tools/soak_compare.py` | `c67db3276d3e309e6e471918a199e447ed0a4e0a87c2f9d79ef25869a5b16cf9` |

## 准入核验与探针口径

- **Stock**：PID `81510`；`host_mapped=false`，text 映射仅有
  `jolt-soak-stock-mod-v2/libbullet282_stock.so`，无 Jolt 宿主、无 `JCTX`。
  本地重编 Bullet 2.82 夹具，不是 APK 自带 Bullet。
- **Jolt C100**：PID `85236`；`host_mapped=true`，映射同时包含
  `jolt-c100-mod-v1/libbullet282_stock.so` 和 `jolt-c100-v1/libdj_backend.dylib`。
  `JCTX 3` 从创建到 `JDESTROY ... 18674 36530` 是同一个测量世界；
  六对 `JWORLD_WINDOW`/`JWINDOW_END` 均在同一上下文内闭合，每个窗口 6000
  原生子步（累计 36000）；最终 `JSLOTS created=26957, destroyed=25539,
  reused=25279, high-water=1678, alive=1418`，证明物理工作真实执行。
- 两局均 `frame_probe=true`、`measurement_complete=true`、
  `validated_measurement=true`、`inputs_unchanged=true`、`lsof_exit_code=0`、
  `anomalies=[]`。六窗均无 `validation_error`，均无 `J*_ERROR`、`LUA ERROR`、
  `SCRIPT ERROR`、`JBOUNDS`、`Death Announcement` 或世界重置请求。
  `validated_windows=false` 仅因严格“全部原始 1504 实体存活”谓词，原因见后文。
- 原装游戏 Lua 均自报 `Lua 5.1`、`LuaJIT 2.1.ROLLING`、`jit.status()==false`；
  `SOAK_INVINCIBLE true` 两局均出现。Stock tick 为
  `254→3254→6254→9254→12254→15254→18254`，Jolt 为
  `263→3263→6263→9263→12263→15263→18263`，均连续六窗各 3000 ticks，
  均打印 `SOAK_COMPLETE 18000`。
- 每窗 `JFRAME` 的 `Scheduler`、`UpdateRest`、`SG`、`Brain` 调用均为 3000，
  elapsed 行的错误计数为 0；两臂所有 12 个窗口的 Lua elapsed 与原生
  `window_ns` 每 tick 差小于 **0.12 µs/tick**。Stock 的五个附加探针每窗
  都是 3000 次；Jolt 窗 1 的 `FrontEnd`/`Emitter`/`UpdateLooper_PostUpdate`
  为 3273 次、窗 2 为 3011 次，其余窗口为 3000 次，与原生外层步调用次数
  `3273`/`3011`/`3000` 相合，实际调用时间均纳入探针统计，不是缺窗。

`frame_probe.lua` 使用游戏 `walltime()` 记录墙钟，不读取 CPU 时间：

- `Scheduler`：`RunScheduler` 的执行区间；`SG`：`SGManager.Update`；
  `Brain`：`BrainManager.Update`。
- `UpdateRest`：按本脚本定义，是从 `RunScheduler` 返回后到 `SG` 进入之间的
  区间（含组件），不是将组件时间从 `SG` 重复相加。
- 其余五个探针：`RunStaticScheduler`、`DrainRPCQueue`、`FrontEnd`、
  `Emitter`、`UpdateLooper_PostUpdate`。所有区间按“当前最内层 zone”分摊，
  `covered = 上述 9 项之和`，`uncovered = native elapsed - covered`。
  两臂每窗 `covered <= elapsed`，且 `covered + uncovered = elapsed` 按定义成立。
- `step_us_total` 是另一个原生物理累加器，只与上述 Lua 墙钟分区并列报告；
  不把它加入/减去 `covered` 或 `uncovered`，以免重复计算。
- `GC took` 只统计每窗日志中 `[instance_0]` 且
  `on thread UpdateJobThread_0` 的记录，按原日志秒数求和并换算 ms/tick，
  **单列呈现，不从 elapsed、covered、uncovered 中重复扣除**。
  它可能落在或其他线程/主线程等待时间上，不能据此推断谁阻塞谁。

## 逐窗绝对值

前九列为 **ms/tick**（每窗 3000 ticks）；`step_us_total` 同时给出窗口总量秒数
及每 tick ms；`GC` 单列给出总和秒、触发次数和每 tick ms。Stock/Jolt 同窗
对照，不把前一 C100 正式口径与本诊断探针口径混比。

| 窗 | 臂 | 原生墙钟 | Scheduler | UpdateRest | SG | Brain | 其它 5 项 | 覆盖合计 | 未覆盖 | `step_us_total` s（ms/t） | GC s / 次数（ms/t） |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | stock | 54.109 | 4.331 | 12.084 | 2.004 | 11.093 | 1.053 | 30.564 | 23.545 | 44.599（14.866） | 17.916 / 69（5.972） |
| 1 | jolt | 42.665 | 4.090 | 11.207 | 1.881 | 10.626 | 1.237 | 29.040 | 13.625 | 15.852（5.284） | 16.113 / 64（5.371） |
| 2 | stock | 57.105 | 6.416 | 13.766 | 2.042 | 11.361 | 1.047 | 34.631 | 22.474 | 40.623（13.541） | 18.667 / 70（6.222） |
| 2 | jolt | 48.683 | 5.887 | 14.777 | 1.922 | 11.731 | 1.037 | 35.354 | 13.329 | 14.085（4.695） | 17.784 / 68（5.928） |
| 3 | stock | 58.051 | 7.726 | 14.509 | 2.016 | 11.161 | 1.104 | 36.517 | 21.534 | 37.417（12.472） | 18.905 / 69（6.302） |
| 3 | jolt | 54.001 | 8.071 | 17.426 | 1.948 | 12.228 | 1.026 | 40.699 | 13.302 | 12.480（4.160） | 19.181 / 71（6.394） |
| 4 | stock | 58.768 | 9.156 | 14.960 | 2.075 | 11.053 | 1.146 | 38.391 | 20.377 | 33.891（11.297） | 18.931 / 69（6.310） |
| 4 | jolt | 57.831 | 10.749 | 18.393 | 2.108 | 12.327 | 1.040 | 44.617 | 13.214 | 11.391（3.797） | 20.015 / 73（6.672） |
| 5 | stock | 53.584 | 9.083 | 13.151 | 1.948 | 9.990 | 1.026 | 35.198 | 18.385 | 29.659（9.886） | 17.190 / 63（5.730） |
| 5 | jolt | 57.780 | 12.710 | 17.599 | 2.136 | 11.623 | 0.998 | 45.066 | 12.714 | 10.092（3.364） | 19.599 / 70（6.533） |
| 6 | stock | 57.278 | 9.018 | 13.935 | 2.305 | 11.580 | 1.103 | 37.941 | 19.337 | 31.080（10.360） | 18.732 / 67（6.244） |
| 6 | jolt | 62.243 | 13.481 | 18.875 | 2.377 | 13.117 | 1.036 | 48.886 | 13.357 | 10.719（3.573） | 21.128 / 74（7.043） |

八个 named 区的调用数/口径同上；Stock 的窗口 1–6 中每窗 GC 次数分别为
`69/70/69/69/63/67`，Jolt 为 `64/68/71/73/70/74`。GC 总时长 Stock
`110.341 s`（`407` 次、全程 `6.130 ms/tick`），Jolt `113.821 s`
（`420` 次、全程 `6.323 ms/tick`）；这些数值不参与下述区间差分对账。

## 逐窗差值与对账（Jolt − Stock，ms/tick）

`Δ墙钟 = ΔScheduler + ΔUpdateRest + ΔSG + ΔBrain + Δ其它 + Δ未覆盖`
（每窗按同一口径闭合；`Δstep_us_total/t` 和独立 `ΔGC` 不参与该加法）。

| 窗 | Δ墙钟 | Δ`step_us_total/t` | ΔScheduler | ΔUpdateRest | ΔSG | ΔBrain | Δ其它 | Δ覆盖 | Δ未覆盖 | ΔGC（独立） |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | -11.444 | -9.582 | -0.241 | -0.877 | -0.123 | -0.467 | +0.184 | -1.524 | -9.920 | -0.601 |
| 2 | -8.422 | -8.846 | -0.529 | +1.011 | -0.120 | +0.370 | -0.009 | +0.723 | -9.145 | -0.294 |
| 3 | -4.050 | -8.312 | +0.345 | +2.917 | -0.068 | +1.066 | -0.078 | +4.182 | -8.232 | +0.092 |
| 4 | -0.937 | -7.500 | +1.592 | +3.433 | +0.032 | +1.275 | -0.106 | +6.227 | -7.163 | +0.361 |
| 5 | +4.196 | -6.522 | +3.627 | +4.448 | +0.188 | +1.632 | -0.028 | +9.868 | -5.671 | +0.803 |
| 6 | +4.966 | -6.787 | +4.463 | +4.940 | +0.071 | +1.537 | -0.067 | +10.946 | -5.980 | +0.799 |

窗 5–6 的 `Δ墙钟` 已为正，尽管同窗 `Δstep_us_total/t` 为 -6.52/-6.79；
窗 1–4 仍为负。窗 1–6 原生物理 `step_us_total` 总量分别为 Stock
`217.270 s`、Jolt `74.619 s`。这只说明两个独立探针的数值关系，不能将
Lua 墙钟差值直接当作 CPU 差值或反过来认定物理时间的因果影响。

## 后半程阶段账本

将窗 4–6（后半程，12000–18000 ticks）单独按窗口等权合并，并列最后两窗
（窗 5–6）作为敏感性检查。每格为 `Δms/tick（对应总秒差）`；
`ΔGC` 仍单列、未扣除。

| 范围 | Δ墙钟 | ΔScheduler | ΔUpdateRest | ΔSG | ΔBrain | Δ其它 | Δ覆盖 | Δ未覆盖 | Δstep/t | ΔGC（独立） |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 全程 1–6 | -2.615（-47.073 s） | +1.543（+27.774 s） | +2.645（+47.619 s） | -0.003（-0.057 s） | +0.902（+16.240 s） | -0.017（-0.313 s） | +5.070（+91.262 s） | -7.685（-138.335 s） | -7.925（-142.651 s） | +0.193（+3.480 s） |
| 前半程 1–3 | -7.972（-71.748 s） | -0.142（-1.274 s） | +1.017（+9.154 s） | -0.104（-0.933 s） | +0.323（+2.907 s） | +0.032（+0.290 s） | +1.127（+10.143 s） | -9.099（-81.891 s） | -8.914（-80.222 s） | -0.268（-2.410 s） |
| **后半程 4–6** | **+2.742（+24.675 s）** | **+3.228（+29.048 s）** | **+4.274（+38.465 s）** | **+0.097（+0.877 s）** | **+1.481（+13.333 s）** | **-0.067（-0.604 s）** | **+9.013（+81.119 s）** | **-6.272（-56.444 s）** | **-6.937（-62.429 s）** | **+0.654（+5.889 s）** |
| 最后两窗 5–6 | +4.581（+27.485 s） | +4.045（+24.271 s） | +4.694（+28.165 s） | +0.130（+0.779 s） | +1.585（+9.510 s） | -0.048（-0.285 s） | +10.407（+62.440 s） | -5.826（-34.954 s） | -6.655（-39.929 s） | +0.801（+4.805 s） |

**数值解释**：全程 Jolt 原生墙钟快 `2.615 ms/tick`（少 47.073 s），但到窗 4
已基本持平，窗 5、6 反超。后半程慢 `2.742 ms/tick`（多 24.675 s），
其中可覆盖的九个探针合计升高 `9.013 ms/tick`（多 81.119 s），大头是
`Scheduler` +3.228、`UpdateRest` +4.274、`Brain` +1.481；`SG` 和其余探针
变化较小。与此同时 `uncovered` 降低 `6.272 ms/tick`（少 56.444 s），
抵消了大部分升高，净留下 `+9.013 - 6.272 = +2.742 ms/tick`。最后两窗
重复同一模式：覆盖项 +10.407 抵消未覆盖项 -5.826，净 +4.581。
`step_us_total` 在后半程反而低 `6.937 ms/tick`；它和覆盖账本不是同一种
计时口径，不能据此外推某个阶段的 CPU 因果。`GC took` 在后半程比前半程
相对更高（Jolt 比 Stock 多 `5.889 s`，即 +0.654 ms/tick），但其线程计时
单列，可能与其他墙钟区间重叠，未从上述任何一项扣除，也不据此断言 GC
导致阶段变慢。

## 原始实体失效与退出（单列）

`validated_windows=false` 只来自对全部原始 1504 实体的严格存活谓词；每窗
`IsValid()` 与 15 类 prefab 对账均通过，没有其他 prefab 失效：

| 累计 ticks | Stock 存活 | Stock 原始 butterfly 失效 | Jolt 存活 | Jolt 原始 butterfly 失效 |
|---:|---:|---:|---:|---:|
| 3000 | 1504 | 0 | 1504 | 0 |
| 6000 | 1498 | 6 | 1495 | 9 |
| 9000 | 1348 | 156 | 1348 | 156 |
| 12000 | 1348 | 156 | 1348 | 156 |
| 15000 | 1348 | 156 | 1348 | 156 |
| 18000 | 1348 | 156 | 1348 | 156 |

其余 14 类（bee、berrybush、dragonflyfurnace、eyeturret、flower、hound、
killerbee、merm、pigman、rabbit、spider、spider_warrior、
winona_battery_high、winona_catapult）每窗失效数均为零。两臂都进入过
day/dusk/day 阶段且没有死亡或重置事件；原始 butterfly 离场是游戏实体
生命周期现象，不解释为物理失败，也不把该严格标志误报为窗口校验失败。

**测后退出不是正常退出**：两臂 `shutdown=game-quit-timeout`、
`normal_process_exit=false`、`process_exit_code=-9`、
`controller_sent_signal=SIGKILL`。日志均出现 `SOAK_QUIT function`、
`c_shutdown false`、`Ending the sim now!`、`lua_close`；Jolt 另有
`JCTX 3 JDESTROY ... 18674 36530`。两者均在 20 秒等待后由夹具终止，
`total_wall_s` 分别为 Stock `1076.408 s`、Jolt `1027.642 s`。
各自克隆根内未发现 dump/tombstone；该退出限制与六窗测量结果分开报告。

## 原始产物哈希

| 路径 | SHA-256 |
|---|---|
| `builds/frame-stock-20261219-a/game.log` | `5f47dc78b6d7f6ba103ba249f4c44b5a6afafe989f143ac732f8d2fee6f14a24` |
| `builds/frame-stock-20261219-a/summary.json` | `fd3448f1305d0767e3ab6fc1009f09ea17af526945a71ba09f5acefd1ddbd7f0` |
| `builds/frame-stock-20261219-a/samples.jsonl` | `6f6cd46c4769dd6f4469890d2fa30e98ba979ad1252372d4fd47de582f9ad933` |
| `builds/frame-stock-20261219-a/mapped-text-files.txt` | `e09bfe3ec5afcc7c4a42fa39813cb080f8a43b99ace3aa179e3e872a1e225fc1` |
| `builds/frame-jolt-20261219-a/game.log` | `7b1506846d4c782c2e7df275f6bcb6b58dd20a7118b5edd91e2c581447e9eaa9` |
| `builds/frame-jolt-20261219-a/summary.json` | `0f5762ce964440bc3928c510e353ebbd06fb0637b7037a84180b719b58eb190e` |
| `builds/frame-jolt-20261219-a/samples.jsonl` | `15261e00557b9004efeec7495f8d6ce27b68f3f2598f9107bed65402a48b3458` |
| `builds/frame-jolt-20261219-a/mapped-text-files.txt` | `13df386ebd46a7d187d252caf85f49969c4b55f3f2e29421f8abf234266545f6` |
| `builds/frame-jolt-20261219-a/soak-compare.json` | `6838f2d75e5cc8e739de7045c75708487c6d7cd42b1215338e0d68b59b4e2d72` |

## 局限

- `--frame-probe` 添加 Lua wrapper 和 `walltime()` 调用，属于诊断口径；
  与之前的非探针 C100 结果不可混作正式性能比较。此次仅一轮反序诊断，
  不能分离运行顺序、探针开销、系统调度与物理实现各自的贡献。
- 所有阶段数值是墙钟，不是 CPU 时间；`Scheduler`/`UpdateRest`/`Brain` 的
  数值变化可能包含等待、抢占、GC 或其他并发活动。上述账本只说明测得墙钟
  的数值分配，不作因果推断，也不把 `step_us_total` 或 GC 重复纳入分区。
- `covered` 只覆盖脚本明确包裹的九个 Lua 调用；`uncovered` 是余量，不是
  单一引擎函数或未知“泄漏”。`GC took` 只覆盖日志明确记录的
  `UpdateJobThread_0` 行，可能与其他墙钟重叠。
- 本实验没有 CPU sampling/ETW，不能把阶段差异断言为 CPU 消耗差异，也不
  能据此声称长期稳定、无热衰减或 Android 真机结论。
