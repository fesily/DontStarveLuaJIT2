# Godot Jolt 实践与 DST 速度异常对照

对照 [Godot 4.6 Jolt 使用说明](https://docs.godotengine.org/en/4.6/tutorials/physics/using_jolt_physics.html)、
[项目设置](https://docs.godotengine.org/en/4.6/classes/class_projectsettings.html)、
[RigidBody3D](https://docs.godotengine.org/en/4.6/classes/class_rigidbody3d.html) 和
[JoltSpace3D](https://github.com/godotengine/godot/blob/4.6-stable/modules/jolt_physics/spaces/jolt_space_3d.cpp)。
Godot 4.0 已移除 Bullet，4.4 内置 Jolt，4.6 新项目默认用 Jolt；
官方迁移说明主要比较 Godot Physics 与 Jolt，不是 Bullet API 兼容性保证。

- Godot 每个 space 做预处理、一次 `Update(p_step, 1, ...)`、后处理。
  DST 保留独立世界、单子步同步返回和批量事件。物理接触求解和订阅事件是两件事。
- Godot 的速度/位置迭代默认 10/2，预判距离和穿透容差均为 0.02，启用刚体对缓存。
  这些与当前 Jolt 5.3.0 默认值相同。Godot 的空间设置没有显式关闭热启动。
  Jolt 的穿透修正改位置，不直接改速度；位置会改变后续接触几何。
- Godot 警告频繁写动态体速度或位姿可能带来意外行为。它提示要测试 DST 的
  `DJ_VELOCITY`，不证明速度命令有错。移除一次命令不等于移除长期控制历史。

## 试验口径

使用 [原始录制](FLIGHT_RUN.md)，按 [诊断构建步骤](FLIGHT.md) 改用新构建目录。
不设置 `DJ_FLIGHT_PREFIX`。原有无参数重放仍强制全程 CRC 与触发句柄匹配。

```sh
caffeinate -diu builds/jolt-ablation-g1/dj_replay builds/flight-run-20261219-a/flight-3.gz --trial 20975 cold 609 1
```

参数依次为切换调用序号、模式、原始触发槽和代次。`baseline` 全程严格匹配并打印
每步目标速度和最终法向 λ 总和。其余模式从切换点一直生效，切换前严格匹配：

| 模式 | 唯一干预 |
|---|---|
| cold | 全世界 `mConstraintWarmStart=false`，包括非接触约束 |
| v20 | 全世界速度迭代 10 → 20 |
| p4 | 全世界位置迭代 2 → 4，宜提前多步 |
| no-cache | 禁用 `mUseBodyPairContactCache`，不等价于清零历史冲量 |
| skip-velocity | 仅跳过目标的 `DJ_VELOCITY`，干预窗口不支持网格命令 |

以原流触发帧为终点，验证压缩流尾。`first_diff=0` 表示未发现运动或触发差异。
`peak` 为切换起所有输出运动的峰速，`hit_frames` 为速度违规帧数，`speed=-1`
表示目标不在输出中。λ 是各接触点累计法向冲量的标量和，不是净冲量。
切换后仍喂入录制的游戏命令，没有游戏反馈。只诊断已录制的异常，不估算 TPS，
不改变游戏的速度门槛，也不据此宣布长期稳定。

## 首个结果

2026-12-19，`cold` 前 20974 步匹配，首次偏离 20975。原始触发步目标
609:1 速度 474.600294、法向 λ 总和 88510.48；仅末步关闭全世界热启动，
相同命令下目标速度 **4.752373**、λ 总和 **27.837**，输出全局峰速 20，
零违规。原始输入包括目标速度命令，未跳过任何命令。
历史冲量的使用对本次异常有因果影响；尚不能确定其累积来源、具体约束或
全程禁用的代价。这里没有修改普通构建。

## 串行离线补测

2026-12-19，使用已经构建好的 `jolt-ablation-g1`，不启动游戏、不重编、
不修改源码，也不重复上面的 `20975 cold`。六组各从原录制开头启动独立进程，
依次执行到原触发帧 20975。每组使用 `caffeinate -diu`，环境中移除
`DJ_FLIGHT_PREFIX`，避免产生新的录制流。`dj_replay` 的 RPATH 指向同目录
`libdj_backend.dylib`。以下三项输入的测前、测后 SHA-256 相同：

| 文件 | SHA-256 |
|---|---|
| `builds/jolt-ablation-g1/dj_replay` | `aa30d8c8ef8e5e31000c16848d3201d75b339ccf7a59e8ffdba47fe6def045dc` |
| `builds/jolt-ablation-g1/libdj_backend.dylib` | `dfa6dc75c8c26b8ba6ef2c74654a2158d018000d48ecbbfa3f36dfac08c15b37` |
| `builds/flight-run-20261219-a/flight-3.gz` | `29380796fdd527a866fe2c6504ad2d69354a058984346a7597db1bc4a9d6522b` |

原始证据位于 `builds/godot-trials-20261219-serial-1/<epoch>-<mode>/`，
每组目录独立，含 `stdout.log`、`stderr.log`、`receipt.json`（精确命令、退出码、
墙钟运行时间、`DJ_FLIGHT_PREFIX` 未设置）。所有六组退出码均为 0、stderr 为空、
读完原流并验证 trailer；没有干预前 CRC 偏离。复现命令如下（输出目录请另取新名）。

```sh
env -u DJ_FLIGHT_PREFIX caffeinate -diu builds/jolt-ablation-g1/dj_replay builds/flight-run-20261219-a/flight-3.gz --trial 20975 baseline 609 1
env -u DJ_FLIGHT_PREFIX caffeinate -diu builds/jolt-ablation-g1/dj_replay builds/flight-run-20261219-a/flight-3.gz --trial 20975 skip-velocity 609 1
env -u DJ_FLIGHT_PREFIX caffeinate -diu builds/jolt-ablation-g1/dj_replay builds/flight-run-20261219-a/flight-3.gz --trial 20975 v20 609 1
env -u DJ_FLIGHT_PREFIX caffeinate -diu builds/jolt-ablation-g1/dj_replay builds/flight-run-20261219-a/flight-3.gz --trial 20975 no-cache 609 1
env -u DJ_FLIGHT_PREFIX caffeinate -diu builds/jolt-ablation-g1/dj_replay builds/flight-run-20261219-a/flight-3.gz --trial 20968 p4 609 1
env -u DJ_FLIGHT_PREFIX caffeinate -diu builds/jolt-ablation-g1/dj_replay builds/flight-run-20261219-a/flight-3.gz --trial 20968 cold 609 1
```

### 结果对照

以下 `speed`、`λ` 和 `hit` 为末帧 20975；峰速 `peak` 为从各自切换点起
所有输出刚体速度的最大值，`first_diff` 比对全世界输出，不局限于目标。

| epoch / 模式 | 首次偏离 | 目标 speed | 目标 λ 总和 | peak | hit / hit_frames | skipped |
|---|---:|---:|---:|---:|---|---:|
| 20975 baseline | 0 | 474.600294 | 88510.476 | 474.600294 | 609:1 / 1 | 0 |
| 20975 skip-velocity | 20975 | 470.623169 | 88495.816 | 470.623169 | 609:1 / 1 | 1 |
| 20975 v20 | 20975 | 446.626412 | 83242.410 | 446.626412 | 609:1 / 1 | 0 |
| 20975 no-cache | 20975 | 474.600294 | 88510.476 | 474.600294 | 609:1 / 1 | 0 |
| 20968 p4 | 20968 | 241.458418 | 20234.503 | 241.458418 | 609:1 / 1 | 0 |
| 20968 cold | 20968 | 0.901462 | 236.953 | 20.045362 | 0:0 / 0 | 0 |

为保证证据可追溯，以下为每组 `stdout.log` 哈希及实测进程墙钟耗时（含读取、
计算及输出，不是游戏 TPS，不作性能比较）：

| 目录 | 墙钟秒 | SHA-256 |
|---|---:|---|
| `20975-baseline` | 16.72 | `ee94c0bc9b68f293f5cf96e7237162207f531790b18765852c5c2a68990f9cae` |
| `20975-skip-velocity` | 21.15 | `de4b97d3ef1cd29c93266e9b1067feb1b1f191be0a0b92cd880e7c180d8224a2` |
| `20975-v20` | 19.73 | `e38a37fb87f1c3b7cdd65b9c26e7f8812485366aaf8709cd116a6e9addc87106` |
| `20975-no-cache` | 15.15 | `7aa6839e6df1feaf6c7c560a45223fd43907a3fb0b379fe509fcb4673222148a` |
| `20968-p4` | 14.93 | `c189cd27f3cce10dcdec59c9e203a0466bdf871a138ca08b16cb7fd36cb1667f` |
| `20968-cold` | 14.93 | `5a17667c44fb695e2ac0a293ea97a6b1c2c0a0620175d19e9bd6fa1c58436b51` |

### baseline 全程目标 λ

`20975-baseline/stdout.log` 共 20975 条连续 epoch，另有一条末尾汇总；
`first_diff=0`，全程 motion CRC 和原触发句柄严格相同，唯一速度违规在 20975。
目标首次出现在 epoch 86（速度 0、λ 6.556）。按实际打印的 λ（小数点后三位）
统计首次 `λ>=阈值`、满足次数和连续性：

| 阈值 | 首次 epoch / λ | 首次 speed | 全程满足次数 / 连续段数 | 最长连续段 | 触发前末段 |
|---:|---|---:|---|---|---|
| 1000 | 125 / 1266.283 | 1.154825 | 8440 / 396 | 4106–4851（746 步） | 20763–20975（213 步，含触发） |
| 10000 | 3767 / 10198.597 | 0.592533 | 221 / 5 | 4286–4375（90 步） | 20891–20975（85 步，含触发） |
| 100000 | 20957 / 107379.196 | 0.372424 | 18 / 1 | 20957–20974（18 步） | 20957–20974，触发帧跌至 88510.476 |

λ 全程最大值在 epoch 20960，为 **135876.990**，当时目标速度只有 0.317402。
第一次达到 1000/10000 并不是永久进入高 λ 状态：1000 先在 125–127 短暂越过，
随后多次回落；10000 首段在 3767–3769，后续在 4286–4375、4463–4504、
4506 单步和 20891–20975。最后 18 步才连续处于 100000 以上；异常速度发生时
法向 λ 标量和反而下降。结合已捕获的接触矢量抵消结果，这支持逐渐累积的大冲量
在最后一步失去抵消、而非最后一步突然增大标量和的结论。

### 八步干预细节

下表为相同目标同一帧的 `speed / λ`：

| epoch | baseline | p4（20968 起） | cold（20968 起） |
|---:|---|---|---|
| 20968 | 0.186643 / 130469.061 | 0.186643 / 130469.061 | 0.076221 / 47.484 |
| 20969 | 0.946830 / 130660.700 | 0.962665 / 130464.351 | 0.962093 / 221.715 |
| 20970 | 0.291018 / 131259.805 | 0.406994 / 130978.416 | 0.324913 / 101.907 |
| 20971 | 0.650219 / 131410.343 | 0.685050 / 131115.481 | 0.634674 / 211.548 |
| 20972 | 0.290204 / 131416.208 | 0.407674 / 131047.387 | 0.020797 / 15.935 |
| 20973 | 0.422967 / 116142.271 | 0.441379 / 116143.220 | 0.560438 / 198.508 |
| 20974 | 1.100496 / 110451.409 | 6.522153 / 109458.304 | 0.145309 / 29.604 |
| 20975 | 474.600294 / 88510.476 | 241.458418 / 20234.503 | 0.901462 / 236.953 |

- `skip-velocity` 确认只删除一个目标速度命令，末步仍以 470.623169 越界，
  目标 λ 几乎不变。仅末步速度设置不是本次失稳发生的必要条件；
  长期控制历史仍是共同输入，本实验没有禁止此前的速度命令。
- `v20` 降低了末步速度和 λ，但仍越界，不能仅增加迭代数结案。
- `no-cache` 与 baseline 的目标末步速度和 λ 打印值相同，仍以相同句柄越界。
  `first_diff=20975` 说明全量运动 CRC 确实改变，不代表整个世界无变化；
  也不能据此否定早期或长期 pair-cache 行为的重要性。这不是清零 warm-start λ。
- `p4` 在切换第一步已经导致全量输出偏离，但目标速度和 λ 打印值不变；
  后续位置修正改变接触几何，末步异常减弱（474.60→241.46），仍高于 200。
  该操作没有在此前七步消除数量级巨大的 λ，不能等同关闭热启动。
- `cold` 在 20968 即令目标 λ 从 130469.061 降至 47.484，此后八步均
  不超过 236.953，末步目标速度 0.901462，窗口全世界峰速约 20.05，零速度违规。
  结合上方已完成的 `20975 cold`，末步或提前八步关闭全世界热启动均避开
  同一次捕获中的异常。这是热启动对本次异常发生的直接干预证据，
  不代表能直接把它定为唯一的累积机制或修复方案。

限制：每个模式仅一次固定输入反事实试验，切换后仍喂入原录制的命令，
没有游戏反馈、不测试旧状态中受损接触缓存的独立清零，也没有执行原流终点
20975 之后的行为。λ 是所有目标相关点在求解结束后的累计法向冲量标量和，
不是净冲量或逐次迭代值；首次越过所选阈值不是已经定位导致累计增长的具体
约束或缓存操作。后续仍需确定大冲量的初始化/热启动载入及其逐帧累积来源，
才能设计对症修复，再进行完整游戏与长稳验证。
