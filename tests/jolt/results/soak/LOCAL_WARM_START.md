# 局部历史冲量继承试验（Jolt flight）

2026-12-19，仅离线诊断。沿用 [FLIGHT_RUN.md](FLIGHT_RUN.md) 的真实
`flight-3.gz` 与 [GODOT_TRIALS.md](GODOT_TRIALS.md) 的全局 cold 对照。
**三种自动的局部风险策略 C/D/E 在末步、最后八步、最后 600 步的九个
试验中均没有原速度门槛违规，也没有原 V 探针的裁限前异常。**
F 只清目标接触；两组也未越界，但末步干预仍留下目标速度 129.918，
不作为自动策略。没有启动游戏，不把离线结果视作修复、真实长稳或性能证据。

## 实现及边界

当时的 `tests/jolt/flight.cmake` 只在 `DJ_FLIGHT=ON` 对 build 目录中的
`ContactConstraintManager.cpp` 插桩副本修改 `sWarmStartConstraint`。
同一源文件的两个插桩锚点从原始源码一次性应用，不修改外部 Jolt cache。
保留已有 `StoreAppliedImpulses` 和 `PhysicsSystem` 的 V 插桩。
本文命令仅记录历史实验环境。当前版本的回放结果见 [JOLT_570.md](JOLT_570.md)。

对于一个接触点：

```
risk = abs(history_normal_lambda * original_inherit_ratio) *
       max(effective_inv_mass_A, effective_inv_mass_B)
```

有效逆质量来自该约束实际使用的 `mInvMass1/2`（包括约束的质量比例），
模板中非动态侧按零有效逆质量计算。只选择原继承比例的缩放，三条
`TemplatedWarmStart`（两个 active friction 轴及法向）传入同一个新比例。
不截断本步新的速度求解冲量、没有修改位置约束、事件订阅或过滤、
接触几何、速度阈值、guest trap 或压缩流格式。

| 模式 | 唯一局部动作 |
|---|---|
| A (`baseline`) | 保持原比例，全程强制 CRC/触发句柄匹配 |
| B (`cold`，已有结果) | 全世界禁用 warm start，包括非接触约束；本轮不重复 |
| C | risk > 100 时将该接触点的继承比例置零 |
| D | risk > 50 时置零 |
| E | risk > 50 时按 `original_ratio * 50/risk` 计算比例，float 舍入不得使计算风险超 50 |
| F | 接触 A 或 B 是指定的完整 handle（本案 609:1）时将比例置零；仅诊断上界 |

局部策略不调用 `SetPhysicsSettings` 来关闭全世界热启动。无试验或
baseline 时返回原 float 比例、保持原物理行为。
通过每世界 `Trial`/`StepInput` 传递模式与目标；每工作线程用已有
`WorkerScratch` 独立保存策略与统计，调度前初始化，所有 Update 任务结束后
才读和合并，调用者 scratch 由已有 RAII 恢复。无全局共享策略或跨世界累计
计数，无游戏订阅参与。只有 flight 编译路径包含诊断 API/数据。

统计口径：

- 每帧 `DETAIL` 中 `warm_points` 是启用 C–F 时实际访问的热启动接触点次数；
  `warm_changed` 是继承比例发生变化的次数，包含原 λ 为零但比例被 F 置零的
  点，不能解释为删除接触或实际非零冲量次数。`target_points/target_changed`
  是涉及 609:1 的同类计数。比例取窗口累计 changed/points。
- `risk_max`/`retained_max` 对应按原/新比例计算的最大历史风险，不是本步
  新冲量上限；`warm_workers` 每步为执行此 hook 的 worker 数（含调用者），
  `TOTAL` 为各步 worker 数累加，不是新线程数。
- `epoch` 保留目标 speed、λ、首个 `hit`；`DETAIL` 增加 618:1 速度、
  全世界后置速度峰值/handle、全部速度违规计数、V 数量和 V 最大速度/handle。
  所有违规体逐个输出 `POST_HIT` / `PRECLAMP`，保留 generation。
  比较阈值仍然是原 float `v.LengthSq() < 40000`。
- V 是已有的速度约束求解后、积分裁限之前的 >=200 异常探针。
  零 V 意味该观测点无记录的异常，不表示裁限前全世界最大速度为零；
  `preclamp_peak=0` 是无观测值的占位，也不是逐迭代/所有内部裁限点的覆盖。
  末帧目标 λ 是 `StoreAppliedImpulses` 最终累计法向标量和。

## 构建、验证、复现

从工作区根执行。编译使用本地 Jolt 源 `0373ec0dd762e4bc2f6acdb08371ee84fa23c6db`，
AppleClang 21.0.0，独立新目录；外部源码 Git 状态仍为空。

```sh
cmake -S tests/jolt -B builds/jolt-local-warm-v1 -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DDJ_ADAPTER_TESTS=ON -DDJ_FLIGHT=ON \
  -DDS_JOLT_SOURCE_DIR="$PWD/builds/jolt-proto-fetch/_deps/joltphysics-src"
cmake --build builds/jolt-local-warm-v1 -j 8
ctest --test-dir builds/jolt-local-warm-v1 --output-on-failure
```

实际顺序先完成构建、无参数严格重放、`--trial ... baseline`，再执行
flight CTest 和后续干预。无参数严格重放的结果为：

```
matched epoch=20975 slot=609 generation=1
```

新 baseline 输出 `first_diff=0 peak=474.600294 hit_frames=1 skipped=0`，
从 epoch 1 到 20975 全部 CRC 和原触发句柄吻合，末步 609:1 为唯一后置
违规和唯一 V。新增 stats 在无局部干预时不计数。两组都验证了 gzip trailer。
所有干预严格检查切换前的 CRC/trigger；从原录制第 1 步启动新进程，
而不是用同一世界连续切策略。后 600 步定义为 20376–20975（含终点）。

下面命令是可复跑参数，环境显式清除 `DJ_FLIGHT_PREFIX`。实际回放串行，
每组有独立新目录 `builds/local-warm-trials-v1/<start>-<mode>`，
无参数为 `strict/`；日志为 `stdout.log`、`stderr.log`、`receipt.json`。
复跑请换新输出路径，避免覆盖原证据。

```sh
exe=builds/jolt-local-warm-v1/dj_replay
input=builds/flight-run-20261219-a/flight-3.gz
env -u DJ_FLIGHT_PREFIX caffeinate -diu "$exe" "$input"
env -u DJ_FLIGHT_PREFIX caffeinate -diu "$exe" "$input" --trial 20975 baseline 609 1
# CDEF each at the final call and the last eight calls.
for start in 20975 20968
do
  for mode in C D E F
  do
    env -u DJ_FLIGHT_PREFIX caffeinate -diu "$exe" "$input" --trial "$start" "$mode" 609 1
  done
done
# All automatic candidates also exercise the last 600 calls.
for mode in C D E
do
  env -u DJ_FLIGHT_PREFIX caffeinate -diu "$exe" "$input" --trial 20376 "$mode" 609 1
done
```

全部 13 个新进程（strict、A、8 个主矩阵、3 个 600-step）退出码 0，
没有 stderr 输出，原流终点/trailer 对账通过。B 的两组结果直接引用
此前报告，没有新启动 B。`analysis.json` 在上述输出根目录下，逐帧组装
汇总并检查 epoch 连续、prefix 首偏时间、计数/峰值一致、策略 risk 上限、
F 只更改目标点、所有 C–F 的 post/V 异常计数为零。

| 文件 | SHA-256 |
|---|---|
| `builds/jolt-local-warm-v1/libdj_backend.dylib` | `76e3f3e417431456b84f44917fbfe620e61c6fb5ac164fba95d78c31c1bea72d` |
| `builds/jolt-local-warm-v1/dj_replay` | `174918f8448b46f6624fc37c126712e96bf3692924e3d9bbbbba5a57d75f3` |
| 原 `flight-3.gz` | `29380796fdd527a866fe2c6504ad2d69354a058984346a7597db1bc4a9d6522b` |
| 原 `jolt-ablation-g1/libdj_backend.dylib` | `dfa6dc75c8c26b8ba6ef2c74654a2158d018000d48ecbbfa3f36dfac08c15b37` |
| `analysis.json` | `40ca779c558833096b6996a85c6b926ed641a72e41357282495518e2dd94e21f` |

原录制、旧 ablation host/replay 的哈希与上轮报告一致。所有试验原始日志
和 receipt 保留，不覆盖旧产物。以下为 `stdout.log` 哈希逐组绑定：

| 目录 | SHA-256 |
|---|---|
| `strict` | `b1c69b3bf80a55c05753ce514d4f6ba7393128e8bc307042c2bc0a174e9c135e` |
| `20975-baseline` | `59253cebb549af5329ad99affbf3d3ad5fedb412374454d1008e00b79ec441bc` |
| `20975-C` | `d48351ce284e3953eb9dfcc02e9760600ad34d29f426209457ee69fa9a2acaa9` |
| `20975-D` | `c8aebe1d949386864879f4a0d47e16cb3a5569e6c2b5a8660e0667b6812b9880` |
| `20975-E` | `e0967d280220022edc29eef77253ac783f17f9636fd6c8d66dc575252e926111` |
| `20975-F` | `a5b1c295ee143ac064707e2298293dc6e28083c654f9cfbddbeed1c77f1c7ecd` |
| `20968-C` | `2d2cd92ca9f2e0be9fc746128dec6e372d708ab8c8dec3fc213b474c5f07c9` |
| `20968-D` | `0060c9676419b148bbc60a0992137d4696b5f2f33dffa924c86a64a71a816393` |
| `20968-E` | `c9d892cea376bda89a8bec69bc9bdf89c786e28a44dcfab6f6cd131d3ce5ee56` |
| `20968-F` | `58a20522149613230174f78d8f3a557297018cffb348dd60204965e4213e5d50` |
| `20376-C` | `193499f15fb4acb4961c6561cd4efea9aef4e02f755677235327f9d94fa042ac` |
| `20376-D` | `ee0dcbf93f6f3e7c3edbdbf12f4b488262e41a6ca75ab15f0aa1edea483c67cc` |
| `20376-E` | `f6ee11157caaffa00cc1197884a6e63383d2797fdc02fef7a104c962429a3cf8` |

## 输出矩阵

末帧是原触发 epoch 20975。`邻` 为 618:1 末帧速度/窗口峰速，
`全局峰值` 为该窗口中任意刚体的输出峰值及 handle（完整 epoch 和目标
窗口峰值见 `analysis.json`）。`post/V` 为窗口内后置与已有 V 探针违规
观测次数。非 baseline 的新试验首次 CRC 偏离均恰为启动干预的 epoch。
B 是上一轮已有数据，邻体、全局峰值 handle、V 没有当时的记录，明确为未知。

| 起点 / 模式 | 609 速度 | 609 λ | 邻（末/峰） | 全局峰值 / handle | post / V |
|---|---:|---:|---|---|---|
| A（三窗口） | 474.600294 | 88510.476 | 17.979 / 17.979 | 474.600 / 609:1 | 1 / 1 |
| 20975 B（已有） | 4.752373 | 27.837 | 未记录 | 20 / 未记录 | 0 / 未记录 |
| 20975 C | 4.752373 | 27.837 | .198 / .198 | 20 / 840:1 | 0 / 0 |
| 20975 D | 4.752373 | 27.837 | .198 / .198 | 20 / 840:1 | 0 / 0 |
| 20975 E | 10.041917 | 1023.935 | .238 / .238 | 20 / 840:1 | 0 / 0 |
| 20975 F | 129.918178 | 23588.779 | 5.890 / 5.890 | 129.918 / 609:1 | 0 / 0 |
| 20968 B（已有） | .901462 | 236.953 | 未记录 | 20.045 / 未记录 | 0 / 未记录 |
| 20968 C | .896293 | 346.319 | .343 / .779 | 20.030 / 797:1 | 0 / 0 |
| 20968 D | .896399 | 346.391 | .344 / .779 | 20.030 / 797:1 | 0 / 0 |
| 20968 E | .903049 | 848.458 | .336 / .880 | 20.030 / 797:1 | 0 / 0 |
| 20968 F | .608530 | 209.898 | .150 / .451 | 20.030 / 797:1 | 0 / 0 |
| 20376 C | .535752 | 706.539 | .149 / 5.000 | 26.893 / 1442:1 | 0 / 0 |
| 20376 D | 1.122192 | 453.990 | .209 / 5.515 | 27.047 / 1442:1 | 0 / 0 |
| 20376 E | 1.154105 | 385.414 | .201 / 9.240 | 24.172 / 1233:54 | 0 / 0 |

A 在这三个观测窗口内的目标、邻体和全世界峰值都出现在原触发帧。
20975 的 C/D 末帧目标速度和 λ 正好与历史 B 的打印值相同，
不能由此宣称全世界状态相同。F 的末步仍有较大的目标异常速度（未过
原 200 门槛）；没有观察到速度越界转移到先前的邻体 618:1 或其它 handle。
窗口内每步都检查全世界全部输出体；当前不是只看 609:1 是否低于 200。

## 干预量与风险

以下按窗口汇总点次数而非唯一接触对，百分比为 `warm_changed / warm_points`。
`609 点` 是 target_changed/target_points。`risk` 与 `retained` 为干预前后
计算风险的窗口最大值；四线程参与（末步 `warm_workers=4`、八步 `32`，
600 步 C/D/E 分别为 2398/2399/2398 个 worker-step）。
未改 A 的热启动比例，B 是全世界开关；不拿这两组的未采集局部统计当零接触点。

| 起点 / 模式 | 更改点 / 总点 | 比例 | 609 点 | max risk → max retained |
|---|---:|---:|---:|---|
| 20975 C | 59 / 1861 | 3.17% | 2 / 5 | 29485.834 → 97.505 |
| 20975 D | 70 / 1861 | 3.76% | 2 / 5 | 29485.834 → 44.940 |
| 20975 E | 70 / 1861 | 3.76% | 2 / 5 | 29485.834 → 50 |
| 20975 F | 5 / 1861 | .27% | 5 / 5 | 29485.834 → 29485.834 |
| 20968 C | 68 / 14954 | .45% | 5 / 56 | 29762.907 → 99.623 |
| 20968 D | 110 / 14932 | .74% | 5 / 56 | 29762.907 → 49.983 |
| 20968 E | 353 / 14932 | 2.36% | 5 / 56 | 29762.907 → 50 |
| 20968 F | 56 / 14949 | .37% | 56 / 56 | 29762.907 → 29762.907 |
| 20376 C | 2431 / 1122901 | .22% | 6 / 3193 | 29005.322 → 99.999 |
| 20376 D | 5525 / 1123484 | .49% | 0 / 2724 | 29005.322 → 49.999 |
| 20376 E | 19358 / 1124434 | 1.72% | 84 / 3018 | 29005.322 → 50 |

所有自动策略的计算 retained risk 都满足该策略边界。这不是限制本步
求解后 λ 的大小；例如末步 E λ 仍为 1023.935。不同策略会导致后续接触点
数量变化，不能按固定分母解释差值为处理器开销。

## 针对性验证与普通构建

`dj_local_warm` CTest 验证 C/D 边界等于阈值时不改、超过时清零，
包括非 1 原继承比例、两侧有效逆质量取 max、负 λ、零逆质量、零比例、
E 部分缩放与舍入、F 两侧及不同 generation、线程计数合并。
使用真实 Jolt/ABI 的 plane + 16 个互不相邻动态球（各固定 4 线程世界，
稀疏订阅全零）进行首子步：各策略与 baseline 输出 CRC 相同，新求解的
目标 normal λ >100，证明没有对新冲量施加历史风险上限。
下一子步的缓存风险 >100，验证 C/D/E 计算上限、F 仅目标点、独立世界
baseline 计数不受影响。包含两个并发调用者与各自 job pool，
与实际离线矩阵的四工作线程计数一起提供隔离和多线程证据。
原 flight 构建实际 **8/8 CTest 通过**，日志
`builds/jolt-local-warm-v1/ctest.log`。

另建普通构建，完全未启用诊断：

```sh
cmake -S tests/jolt -B builds/jolt-local-warm-plain-v1 -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DDJ_ADAPTER_TESTS=ON -DDJ_FLIGHT=OFF \
  -DDS_JOLT_SOURCE_DIR="$PWD/builds/jolt-proto-fetch/_deps/joltphysics-src"
cmake --build builds/jolt-local-warm-plain-v1 -j 8
ctest --test-dir builds/jolt-local-warm-plain-v1 --output-on-failure
```

普通构建 **6/6 CTest 通过**；`otool -L` 无 zlib，`nm -g` 无 flight
或 `dj_warm*`/`dj_probe` 符号。其 `libdj_backend.dylib` SHA-256
`3629fa5adb2792f94c547fb0ca7546858a9dcea4ff5dc569b5d896f7a2a6856b`
和原先 `builds/jolt-force-v1/libdj_backend.dylib` 逐字节一致，直接验证
普通 host 未发生变更。两套构建及各自 CTest/构建日志均留存。

## 结论和建议

- 全局关闭 warm start 并非这段录制避免异常的唯一办法。局部筛除少量
  高风险继承冲量就可以抑制触发值，在末步 C/D 只改 2/5 个目标接触点，
  不用关闭所有点、关节或非接触约束的历史冲量。
- F 只清目标时末步仍产生 129.918 的速度，局部历史清理并不保证
  约束网络不向目标重新分配大冲量。这八步 F 同样没有观察到速度越界，
  但不能把已知 slot、generation 写死当成产品自动策略。
- 600 步 D 在整个窗口 2724 次目标接触热启动中直接更改 **0 次**，
  却仍避开了真实触发帧；早期局部处理影响了后续整体接触网络/状态。
  这说明只盯目标的缓存不足以理解长期传播，不是证明某个唯一接触对根因。
- 若要扩展实验证据，C 在本次三种窗口中以最少的自动比例调整消除异常，
  可作为保留最多正常历史的优先对照；E 保留被筛中点的部分继承量，
  但 600 步反复调整比例更高，D 则提供更保守清零阈值。不能仅凭单轨迹
  的调节次数推导性能或产品默认阈值。

局限：仅针对一个真实捕获，反事实干预后仍喂入原游戏命令，不含游戏对
新接触、位置和速度的反馈；所有试验在原触发帧停止，未验证之后或 18000
ticks 长稳。V 覆盖既有积分裁限观测点，未覆盖逐次迭代/其他所有内部
速度处理。该 risk 忽略切向冲量自身及角惯量（按同一比例处理切向），不是
严格的全世界速度界限或累计能量约束。`λ` 早期增长的缓存/约束具体机制仍未
定位。先用更多不同真实录制及原生重叠/密集接触案例复核，追踪 warm-start
缓存写回和累计来源，再验证普通游戏中的行为、长稳与性能。此次没有启用
任何游戏端策略或改动普通构建。
