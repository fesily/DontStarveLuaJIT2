# 投石机弹丸生命周期与唤醒策略四臂长测

2026-12-19，在 macOS 托管 Android DST 2.3.1 的同一 1504 原点快照上，按
`dst-performance` 技能、项目 `AGENTS.md` 和 `LIFE_SMOKE.md` 的口径，
独占串行完成四局长测，顺序为：

1. `life-stock`
2. `life-jolt`
3. `awake-jolt`
4. `awake-stock`

每局单进程、单世界、预热 180 ticks、六窗各 3000 ticks，共 18000 ticks。
所有运行均使用 `--measurement-only --protect-player --life-probe
--ticks 18000 --span 3000 --timeout 2400`；两个 awake 臂额外加
`--awake-rocks`。未改代码、未重编、未使用 frame/work/flight 探针。

**这是投石机弹丸生命周期与 `SetCanSleep` 干预诊断，不是正式性能对比。**
四局均 `measurement_complete=true`、`validated_measurement=true`、
`inputs_unchanged=true`、`anomalies=[]`、`bounds_diagnostics=[]`，
每窗均有完整的 `life` 与物理指标。四局测后均在收到 `c_shutdown(false)`
后退出超时，由夹具 `SIGKILL` 得到进程码 `-9`；不视为正常退出。

## 复现命令与证据身份

四局均设置 `ORCA_BACKGROUND_LAUNCH=1`，`soak.py` 默认启动
`caffeinate -diu`（未传 `--no-wake`），均使用 `python3.12 -B`。实际命令：

```sh
env ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/life-stock-20261219-a --arm stock \
  --module builds/jolt-soak-stock-mod-v2/libbullet282_stock.so \
  --measurement-only --protect-player --life-probe \
  --ticks 18000 --span 3000 --timeout 2400

env ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/life-jolt-20261219-a --arm jolt \
  --module builds/jolt-c100-mod-v1/libbullet282_stock.so \
  --host builds/jolt-c100-v1/libdj_backend.dylib \
  --measurement-only --protect-player --life-probe \
  --ticks 18000 --span 3000 --timeout 2400

env ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/awake-jolt-20261219-a --arm jolt \
  --module builds/jolt-c100-mod-v1/libbullet282_stock.so \
  --host builds/jolt-c100-v1/libdj_backend.dylib \
  --measurement-only --protect-player --life-probe --awake-rocks \
  --ticks 18000 --span 3000 --timeout 2400

env ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/awake-stock-20261219-a --arm stock \
  --module builds/jolt-soak-stock-mod-v2/libbullet282_stock.so \
  --measurement-only --protect-player --life-probe --awake-rocks \
  --ticks 18000 --span 3000 --timeout 2400

python3.12 -B tests/jolt/tools/soak_compare.py \
  builds/life-jolt-20261219-a builds/life-stock-20261219-a \
  builds/life-jolt-20261219-a/soak-compare.json

python3.12 -B tests/jolt/tools/soak_compare.py \
  builds/awake-jolt-20261219-a builds/awake-stock-20261219-a \
  builds/awake-jolt-20261219-a/soak-compare.json
```

两次 `soak_compare.py` 均退出码 0。它确认每对的共同有效窗为 1-6，
`life_probe=true`、配对内的 `awake_rocks` 一致、`soak_script_sha256`
相同、主机映射状态正确，快照/运行时/VM/APK/preload/种子/原点一致，六窗
连续且输入未变。

| 输入或脚本 | SHA-256 |
|---|---|
| `builds/jolt-soak-stock-mod-v2/libbullet282_stock.so` | `62d40ee2b6b7268559eb43fa20421ea5e66f0b426e883f6b7f681ef491363e8c` |
| `builds/jolt-c100-mod-v1/libbullet282_stock.so` | `86fd09d3618fb20615f63e2339778065bc08a3a085a0d645fafbd952502d9888` |
| `builds/jolt-c100-v1/libdj_backend.dylib` | `d126f23e334d07851487c07166d4089b50a86542b0d54ebf422422bc0e458fa1` |
| `builds/fixture-v2/world` | `ae1bbb29f98477b9591efef2755ae344a73341a795ece2cedd449a1f684070e5` |
| `macapk-runtime` | `13c44561c4c1f1c90f92f8f155113774535bc736fd8b554cdc44b1b93ae30ff5` |
| DST 2.3.1 APK | `ef07f3211f74145e291475717b5b80e56750b99aca0a53d9e047a8fbc7751aa0` |
| APK 内 `libDontStarve.so` | `72d5ef2ef13b5db14041f897858762f9d7e4d1c89c144e94fd370c3a3f71f478` |
| 默认两局共同 `soak_script_sha256` | `f33c4c67b0449006c242cec9dba90161672280edbb4a824a4b498da4de2d442d` |
| awake 两局共同 `soak_script_sha256` | `fb88c7cb62a02ab623443e358f6325335d4ab30e70fbbcf919057773f4c70c06` |
| `tests/jolt/tools/soak.py` | `dc57862aea3272d6d9c9f61378684524bd49f7f12d7274978e4396f81cb61997` |
| `tests/jolt/tools/soak.lua` | `b42543d59cae9db1640f9c518b151f49553cbb6a71d82e22e26545ca34d87acb` |
| `tests/jolt/tools/life_probe.lua` | `3795f316cf1e8c0e2ff5039da0b1c8958df9dd5e848409e1ae8c360851051d6e` |
| `tests/jolt/tools/life_metrics.py` | `cc2be3d8c4c23ddc76b6756841f4690e56b0ec79400209ed2d1084ed50bfe011` |
| `tests/jolt/tools/soak_compare.py` | `bf5ec93f03c1129e167f7c815665c439202cd5e695c3ab125395ea34acc08dea` |

默认两局与 awake 两局的 `soak_script_sha256` 不同，是因为 staged Lua 中
`SOAK_AWAKE_ROCKS` 分别替换为 `false` 与 `true`；每对内部完全一致。
Stock 两局都只映射本地重编的 `jolt-soak-stock-mod-v2` 夹具，不含 Jolt
宿主，不是 APK 自带 Bullet 原版。四局 summary 的 `git_head` 均为
`9e65e7d8edfae5d65ddc7cc89e029b11871584bd`；本轮未改源码或重编。

## 准入、世界映射、玩家保护与首窗检查

| 臂 | PID | host_mapped | 测量窗 ticks | 进程/世界 | 结论 |
|---|---:|---|---|---|---|
| life-stock | 6999 | false | 223→3223→6223→9223→12223→15223→18223 | 无 `JCTX`，仅 stock 模块 | 六窗有效 |
| life-jolt | 8292 | true | 228→3228→6228→9228→12228→15228→18228 | 六窗均 `context=3`，末窗后 `JDESTROY` | 六窗有效 |
| awake-jolt | 11077 | true | 220→3220→6220→9220→12220→15220→18220 | 六窗均 `context=3`，末窗后 `JDESTROY` | 六窗有效 |
| awake-stock | 13841 | false | 218→3218→6218→9218→12218→15218→18218 | 无 `JCTX`，仅 stock 模块 | 六窗有效 |

- 四局 text 映射均含 `macapk-runtime`；Stock 含
  `jolt-soak-stock-mod-v2/libbullet282_stock.so`，Jolt 含
  `jolt-c100-mod-v1/libbullet282_stock.so` 和
  `jolt-c100-v1/libdj_backend.dylib`。四局 `lsof_exit_code=0`。
- Jolt 两局的世界生命周期在窗口内均为 `JCTX 3`，六对
  `JWORLD_WINDOW`/`JWINDOW_END` 闭合，并在 `SOAK_COMPLETE` 后销毁；
  `soak_compare.py` 核验共同窗均为单一上下文。
- 四局均出现 `DS_WORLD_REPLAYED D9A8E0CB75A7AFC8 2379383`、
  `DS_WORLD_ACTIVE ... 123456 0 0`、`SOAK_INVINCIBLE true` 和
  `SOAK_WARMUP 180 Lua 5.1 function table LuaJIT 2.1.ROLLING false`。
  `jit.status()` 均为 false，四局均为游戏原装 Lua 执行路径与同一 VM
  自报。
- **首臂首窗门禁**：`life-stock` 窗 1 出现 `JLIFE_TOTAL 1 27039`，
  投石机行正常：
  `start_active=70, launches=763, active=833, hits=0, cancels=0,
  old=804, asleep=804, high=804, invalid=0, animations=833,
  n=833`。活动收支 `70+763-0=833`，实体总数与 341 个 prefab 行相加
  一致，未出现异常，因此继续完成整臂。
- 四局窗口内均未命中 `J*_ERROR`、`LUA ERROR`、`SCRIPT ERROR`、
  `JBOUNDS`、`DS_PERF_MEASURE_STOP_ERROR`、`invalid boat collision`
  或脚本 traceback。

## Life 探针口径与不可混用的边界

`life_probe.lua` 在预热结束时调用一次 `life_snapshot(0)`，之后每个窗口
末尾调用 `life_snapshot(i)`。它包装 `complexprojectile` 类的
`Launch`、`Hit`、`Cancel`，记录发射 tick、命中次数和命中耗时，然后扫描
当前全部 `Ents` 做 prefab 普查。`life_metrics.py` 校验
`JLIFE_TOTAL`、各行字段、实体总和、活动/更新/动画计数不超过 `n`，
以及 `old` 必须拆分为 `invalid + low + mid + high`。

- `start`、`start_active` 是该行在上一快照的 prefab 总数和活动数；`n` 是
  当前 prefab 总数；`launches`、`hits`、`cancels` 是窗口内的函数调用数。
  由于跨窗在途弹丸存在，*当前窗的 hits 可以来自上一窗 launch*。
- `active` 要求 `HasTag("activeprojectile")`；`updating` 要求
  `complexprojectile` 已进入实体的 `updatecomponents`；`old` 是
  `TheSim:GetTick()` 年龄达到 150 ticks 的活动弹丸。
- 老弹丸高度仅在 `old` 中分类：`low` 为 `y<=0.05`，`mid` 为
  `0.05<y<=0.5`，`high` 为 `y>0.5`。`falling` 是脚本速度
  `c.velocity.y<0`，`still` 是刚体竖直速度绝对值 `<0.01`，
  `asleep` 是 `entity:IsAsleep()`，`invalid` 是坐标或速度非有限值。
- 唤醒策略只在 `winona_catapult_projectile` 的 `Launch` 中调用
  `entity:SetCanSleep(false)`，不改阈值、不改模块。`Hit` 的处理会进入
  `Cancel`，所以 awake 两臂观察到的 `cancels==hits`；活动收支按
  `start_active + launches - hits = active` 核对，不能把 `hits` 与
  `cancels` 重复相减。默认两臂两者均为 0，活动完全由发射累积。
- `animations` 统计的是投石机弹丸引用、且自身没有 prefab 的无名动画
  子实体；这些子实体本身已计入普查行 `<none>`。**`animations` 不能再
  加到 `n`、投石机行或 `JLIFE_TOTAL`**。
- `prefab_checks` 是 `soak.lua` 对最初 1504 个实体的严格存活谓词；
  `life` 普查则统计当前世界中所有实体，包含温暖或后续新生成的个体。
  两者不能混作同一口径。

这是边界快照式生命周期探针，不是逐 tick 事件追踪；它只保留命中计数和
累计 tick 差，不能直接得到逐次命中的时间分布，也不直接测量休眠刚体
是否被移出物理世界。

## 逐窗性能、投石机目标与实体总量

`墙钟 s` 是 `BEGIN` 到 `END`，墙钟 TPS 为 3000 ticks 除以该墙钟；
`step 总 s` 与 `ms/子步` 来自原生物理计数器。`存活/缺失` 是对最初
1504 个实体的检查。`JLIFE_TOTAL` 是该窗末尾全部 prefab 行的 `n` 之和。

| 臂 | 窗 | ticks | 墙钟 s | 墙钟 TPS | step 总 s | ms/子步 | 存活/缺失 | 有目标投石机 | JLIFE_TOTAL |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| life-stock | 1 | 223→3223 | 159.459 | 18.814 | 44.694 | 7.449 | 1504/0 | 28 | 27039 |
| life-stock | 2 | 3223→6223 | 166.303 | 18.039 | 39.541 | 6.590 | 1503/1 | 18 | 27988 |
| life-stock | 3 | 6223→9223 | 169.719 | 17.676 | 35.035 | 5.839 | 1348/156 | 13 | 28227 |
| life-stock | 4 | 9223→12223 | 168.852 | 17.767 | 32.759 | 5.460 | 1348/156 | 10 | 28588 |
| life-stock | 5 | 12223→15223 | 160.051 | 18.744 | 29.296 | 4.883 | 1348/156 | 9 | 28867 |
| life-stock | 6 | 15223→18223 | 169.353 | 17.714 | 30.774 | 5.129 | 1348/156 | 8 | 29124 |
| life-jolt | 1 | 228→3228 | 125.223 | 23.957 | 14.163 | 2.361 | 1504/0 | 35 | 27493 |
| life-jolt | 2 | 3228→6228 | 143.434 | 20.915 | 14.313 | 2.385 | 1486/18 | 33 | 29090 |
| life-jolt | 3 | 6228→9228 | 160.263 | 18.719 | 12.668 | 2.111 | 1348/156 | 32 | 30218 |
| life-jolt | 4 | 9228→12228 | 184.925 | 16.223 | 12.037 | 2.006 | 1348/156 | 29 | 31841 |
| life-jolt | 5 | 12228→15228 | 202.567 | 14.810 | 10.796 | 1.799 | 1348/156 | 19 | 32905 |
| life-jolt | 6 | 15228→18228 | 227.799 | 13.170 | 12.204 | 2.034 | 1348/156 | 17 | 33854 |
| awake-jolt | 1 | 220→3220 | 115.465 | 25.982 | 14.727 | 2.454 | 1504/0 | 36 | 25414 |
| awake-jolt | 2 | 3220→6220 | 119.427 | 25.120 | 14.128 | 2.355 | 1493/11 | 30 | 25339 |
| awake-jolt | 3 | 6220→9220 | 122.690 | 24.452 | 13.335 | 2.222 | 1348/156 | 19 | 25078 |
| awake-jolt | 4 | 9220→12220 | 122.167 | 24.557 | 12.154 | 2.026 | 1348/156 | 13 | 25116 |
| awake-jolt | 5 | 12220→15220 | 117.538 | 25.524 | 11.097 | 1.849 | 1348/156 | 5 | 25064 |
| awake-jolt | 6 | 15220→18220 | 116.516 | 25.747 | 10.604 | 1.767 | 1348/156 | 2 | 25128 |
| awake-stock | 1 | 218→3218 | 150.049 | 19.993 | 43.471 | 7.245 | 1504/0 | 27 | 25375 |
| awake-stock | 2 | 3218→6218 | 143.068 | 20.969 | 39.195 | 6.533 | 1502/2 | 17 | 25342 |
| awake-stock | 3 | 6218→9218 | 135.720 | 22.104 | 35.197 | 5.866 | 1348/156 | 12 | 25104 |
| awake-stock | 4 | 9218→12218 | 131.663 | 22.785 | 32.449 | 5.408 | 1348/156 | 12 | 25077 |
| awake-stock | 5 | 12218→15218 | 121.167 | 24.759 | 28.741 | 4.790 | 1348/156 | 12 | 25113 |
| awake-stock | 6 | 15218→18218 | 132.287 | 22.678 | 31.657 | 5.275 | 1348/156 | 9 | 25143 |

四臂每窗 `catapults_powered=38`；`catapults_with_target` 随窗口变化且
臂间不同，说明投石机实际战斗工作量并不相同。每窗 `server_tps` 与墙钟
TPS 相差均在 0.06 TPS 内，方向一致。

原生物理计数边界有 ±1 子步：`life-jolt` 窗 1 为 5999、其余 6000；
`awake-stock` 窗 6 为 6001、其余 6000；其余两臂每窗均为 6000。
`soak_compare.py` 接受并按保存的 `substeps` 做加权。六窗 tick 边界和
有效性不受此边界差值影响，但该 ±1 的精确来源本次未另行测量。

## 投石机弹丸逐窗生命周期

### 默认策略：life-stock 与 life-jolt

表中 `老/眠/高` 分别是 `old`、`asleep`、`high`；`低/中/仍/无效` 分别是
`low`、`mid`、`still`、`invalid`。本组所有窗口还满足
`falling=old`、`hits=cancels=0`、`n=active=animations`。

| 臂 | 窗 | 起始活动 | 发射 | 命中 | 取消 | 活动 | 收支 S+L-H | 老/眠/高 | 低/中/仍/无效 | 最大年龄 | animations | n |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| life-stock | 1 | 70 | 763 | 0 | 0 | 833 | 70+763-0=833 | 804/804/804 | 0/0/0/0 | 3126 | 833 | 833 |
| life-stock | 2 | 833 | 482 | 0 | 0 | 1315 | 833+482-0=1315 | 1300/1300/1300 | 0/0/0/0 | 6126 | 1315 | 1315 |
| life-stock | 3 | 1315 | 262 | 0 | 0 | 1577 | 1315+262-0=1577 | 1566/1566/1566 | 0/0/0/0 | 9126 | 1577 | 1577 |
| life-stock | 4 | 1577 | 164 | 0 | 0 | 1741 | 1577+164-0=1741 | 1735/1735/1735 | 0/0/0/0 | 12126 | 1741 | 1741 |
| life-stock | 5 | 1741 | 141 | 0 | 0 | 1882 | 1741+141-0=1882 | 1877/1877/1877 | 0/0/0/0 | 15126 | 1882 | 1882 |
| life-stock | 6 | 1882 | 115 | 0 | 0 | 1997 | 1882+115-0=1997 | 1991/1991/1991 | 0/0/0/0 | 18126 | 1997 | 1997 |
| life-jolt | 1 | 76 | 985 | 0 | 0 | 1061 | 76+985-0=1061 | 999/999/999 | 0/0/0/0 | 3131 | 1061 | 1061 |
| life-jolt | 2 | 1061 | 811 | 0 | 0 | 1872 | 1061+811-0=1872 | 1845/1845/1845 | 0/0/0/0 | 6131 | 1872 | 1872 |
| life-jolt | 3 | 1872 | 714 | 0 | 0 | 2586 | 1872+714-0=2586 | 2556/2556/2556 | 0/0/0/0 | 9131 | 2586 | 2586 |
| life-jolt | 4 | 2586 | 790 | 0 | 0 | 3376 | 2586+790-0=3376 | 3335/3335/3335 | 0/0/0/0 | 12131 | 3376 | 3376 |
| life-jolt | 5 | 3376 | 534 | 0 | 0 | 3910 | 3376+534-0=3910 | 3887/3887/3887 | 0/0/0/0 | 15131 | 3910 | 3910 |
| life-jolt | 6 | 3910 | 453 | 0 | 0 | 4363 | 3910+453-0=4363 | 4347/4347/4347 | 0/0/0/0 | 18131 | 4363 | 4363 |

默认两局共六窗内没有任何 Hit 或 Cancel，发射只增不减：

- `life-stock` 累计发射 `1927`，活动从 `70` 增至 `1997`；每窗所有
  `old` 弹丸全部处于休眠，全部高度 `>0.5`（`high`），全部脚本竖直
  速度 `<0`（`falling`）；没有低/中高度、静止或无效样本；最大年龄逐窗
  为 `3126→18126`。
- `life-jolt` 累计发射 `4287`，活动从 `76` 增至 `4363`；
  逐窗 `old` 弹丸同样全部休眠、全部高且下落，低/中/静止/无效均为 0；
  最大年龄 `3131→18131`。
- `animations` 逐窗等于活动弹丸数（Stock `833→1997`，Jolt
  `1061→4363`），表示这些弹丸各有计入 `<none>` 的无名动画子实体。
  它们不再另加到 `n` 或 `JLIFE_TOTAL`。
- 默认两局没有命中样本，因此平均命中 ticks 不适用（`timed=0`），不能
  报为 0 ticks。

### 唤醒策略：awake-jolt 与 awake-stock

`平均命中ticks` 为该窗 `ticks / timed`，其中 `ticks` 是所有已计时命中
从 `Launch` 到 `Hit` 的 tick 差之和。`老/眠/高/低/中/无效` 列在最右。

| 臂 | 窗 | 起始活动 | 发射 | 命中 | 取消 | 活动 | 收支 S+L-H | 平均命中ticks | 命中/计时数 | 老/眠/高/低/中/无效 | 最大年龄 | n/active/anim |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| awake-jolt | 1 | 0 | 1048 | 1021 | 1021 | 27 | 0+1048-1021=27 | 22.928 | 23409/1021 | 0/0/0/0/0/0 | 8 | 27/27/27 |
| awake-jolt | 2 | 27 | 805 | 830 | 830 | 2 | 27+805-830=2 | 22.760 | 18891/830 | 0/0/0/0/0/0 | 20 | 2/2/2 |
| awake-jolt | 3 | 2 | 579 | 580 | 580 | 1 | 2+579-580=1 | 22.812 | 13231/580 | 0/0/0/0/0/0 | 12 | 3/1/1 |
| awake-jolt | 4 | 1 | 402 | 398 | 398 | 5 | 1+402-398=5 | 22.957 | 9137/398 | 0/0/0/0/0/0 | 23 | 7/5/5 |
| awake-jolt | 5 | 5 | 232 | 236 | 236 | 1 | 5+232-236=1 | 22.983 | 5424/236 | 0/0/0/0/0/0 | 11 | 2/1/1 |
| awake-jolt | 6 | 1 | 92 | 93 | 93 | 0 | 1+92-93=0 | 22.774 | 2118/93 | 0/0/0/0/0/0 | 0 | 0/0/0 |
| awake-stock | 1 | 18 | 691 | 706 | 706 | 3 | 18+691-706=3 | 22.834 | 16121/706 | 0/0/0/0/0/0 | 12 | 5/3/3 |
| awake-stock | 2 | 3 | 490 | 492 | 492 | 1 | 3+490-492=1 | 23.490 | 11557/492 | 0/0/0/0/0/0 | 15 | 5/1/1 |
| awake-stock | 3 | 1 | 358 | 355 | 355 | 4 | 1+358-355=4 | 23.434 | 8319/355 | 0/0/0/0/0/0 | 21 | 6/4/4 |
| awake-stock | 4 | 4 | 231 | 235 | 235 | 0 | 4+231-235=0 | 23.634 | 5554/235 | 0/0/0/0/0/0 | 0 | 0/0/0 |
| awake-stock | 5 | 0 | 209 | 206 | 206 | 3 | 0+209-206=3 | 23.655 | 4873/206 | 0/0/0/0/0/0 | 12 | 3/3/3 |
| awake-stock | 6 | 3 | 160 | 161 | 161 | 2 | 3+160-161=2 | 23.814 | 3834/161 | 0/0/0/0/0/0 | 24 | 3/2/2 |

- `awake-jolt` 累计发射 `3158`、命中 `3158`、取消 `3158`、计时
  `3158`，命中 tick 合计 `72210`，全程平均 `72210/3158 = 22.866 ticks`；
  各窗平均在 `22.760-22.983`，末窗活动归零。
- `awake-stock` 累计发射 `2139`、命中 `2155`、取消 `2155`、计时
  `2155`，命中 tick 合计 `50258`，全程平均 `50258/2155 = 23.322 ticks`；
  各窗平均从 `22.834` 升至 `23.814`，末窗仍有 2 枚活动弹丸。
- 两臂 awake 的 `cancels==hits`，且每窗
  `start_active + launches - hits == active` 严格闭合；命中时的 Cancel
  是同一事件链，不能重复相减。
- awake 两臂所有快照的 `old=0`，因此 `asleep/low/mid/high` 也都为 0；
  活动弹丸最大年龄只有 `0-24 ticks`。这说明边界快照里没有年龄达 150
  ticks 的活动弹丸可做老弹丸睡眠/高度判定，*不等于证明任何时刻都从未
  休眠*。
- awake 两臂 `animations` 逐窗等于 `active`：Jolt
  `27/2/1/5/1/0`，Stock `3/1/4/0/3/2`。`awake-jolt` 窗 3、4、5 与
  `awake-stock` 窗 1、2、3、6 出现 `n>active`（多 2），表示命中后已经
  失去活动标签但尚未从 prefab 普查消失的弹丸，不能当作正在飞行库存。
  这些 `animations` 引用的无名子实体已计入 `<none>`，不重复相加。

## 世界净增与主要 prefab 变化

预热结束的 `life_snapshot(0)` 不打印 `JLIFE_TOTAL`，但窗 1 各行的
`start` 是该快照的 prefab 计数，因此可直接求和得到“窗 1 前”世界总数。
逐窗世界总数见上表；逐窗相对上一快照的净变化和主要驱动 prefab：

| 臂/窗 | 世界净变化 | 主要正向 prefab 变化 | 主要负向 prefab 变化 |
|---|---:|---|---|
| life-stock/1 | +1719 | `<none> +838`、`winona_catapult_projectile +763` | `crow -1` |
| life-stock/2 | +949 | `<none> +491`、`projectile +482` | `eye_charge -41`、`butterfly -1` |
| life-stock/3 | +239 | `<none> +286`、`projectile +262`、`flower +22` | `inventoryitem_classified -165`、`butterfly -160` |
| life-stock/4 | +361 | `projectile +164`、`<none> +150`、`flower +29` | `robin -2` |
| life-stock/5 | +279 | `projectile +141`、`<none> +140`、`flower +9` | `eye_charge -12` |
| life-stock/6 | +257 | `projectile +115`、`<none> +100`、`flower +28` | `red_leaves -1`、`seeds -1` |
| life-jolt/1 | +2140 | `<none> +1080`、`projectile +985`、`inventory +22` | 无 |
| life-jolt/2 | +1597 | `projectile +811`、`<none> +802`、`flower +11` | `butterfly -17`、`inventory -16` |
| life-jolt/3 | +1128 | `projectile +714`、`<none> +681`、`flower +21` | `inventory -147`、`butterfly -143` |
| life-jolt/4 | +1623 | `projectile +790`、`<none> +788`、`flower +31` | `inventory -3`、`robin -3` |
| life-jolt/5 | +1064 | `projectile +534`、`<none> +522`、`flower +10` | `eye_charge -19` |
| life-jolt/6 | +949 | `projectile +453`、`<none> +452`、`flower +35` | `wave_shore -2`、`robin -1` |
| awake-jolt/1 | +144 | `eye_charge +46`、`<none> +39`、`inventory +21` | `projectile -10` |
| awake-jolt/2 | -75 | `flower +23`、`shatterfx +4`、`bee +2` | `eye_charge -46`、`projectile -25`、`<none> -18` |
| awake-jolt/3 | -261 | `flower +23`、`<none> +19`、`wave_shore +3` | `inventory -155`、`butterfly -150` |
| awake-jolt/4 | +38 | `flower +15`、`eye_charge +12`、`projectile +4` | `robin -1` |
| awake-jolt/5 | -52 | `flower +5`、`inventory +3`、`butterfly +2` | `<none> -46`、`eye_charge -12`、`projectile -5` |
| awake-jolt/6 | +64 | `flower +31`、`<none> +26`、`inventory +4` | `projectile -2`、`wave_shore -1` |
| awake-stock/1 | +120 | `<none> +41`、`eye_charge +39`、`inventory +22` | `projectile -28`、`beefaloherd -2` |
| awake-stock/2 | -33 | `flower +10`、`bee +2`、`crow +1` | `eye_charge -39`、`<none> -4`、`butterfly -2` |
| awake-stock/3 | -238 | `<none> +51`、`flower +31`、`shatterfx +3` | `inventory -162`、`butterfly -159` |
| awake-stock/4 | -27 | `flower +19`、`eye_charge +9`、`beefalowool +3` | `<none> -52`、`projectile -6`、`rabbit -2` |
| awake-stock/5 | +36 | `<none> +28`、`flower +8`、`projectile +3` | `eye_charge -9`、`robin -3` |
| awake-stock/6 | +30 | `flower +38`、`inventory +7`、`beefalowool +3` | `<none> -18`、`wave_shore -3` |

表中 `inventory` 是 `inventoryitem_classified`，`projectile` 是
`winona_catapult_projectile`，`shatterfx` 是
`winona_battery_high_shatterfx`。更完整的全程起点到窗 6 汇总：

| 臂 | 窗1前总数 | 窗6总数 | 全程测量净增 | 主要 prefab 变化（窗1前→窗6） |
|---|---:|---:|---:|---|
| life-stock | 25320 | 29124 | +3804 | `<none> 2298→4303 (+2005)`；`projectile 70→1997 (+1927)`；`butterfly 156→5 (-151)`；`inventory 2186→2053 (-133)`；`flower 509→613 (+104)` |
| life-jolt | 25353 | 33854 | +8501 | `<none> 2340→6665 (+4325)`；`projectile 76→4363 (+4287)`；`butterfly 157→4 (-153)`；`inventory 2182→2046 (-136)`；`flower 509→620 (+111)` |
| awake-jolt | 25270 | 25128 | -142 | `butterfly 157→4 (-153)`；`inventory 2191→2057 (-134)`；`flower 509→607 (+98)`；`projectile 37→0 (-37)`；`<none> 2277→2300 (+23)` |
| awake-stock | 25255 | 25143 | -112 | `butterfly 157→4 (-153)`；`inventory 2186→2055 (-131)`；`flower 509→616 (+107)`；`<none> 2271→2317 (+46)`；`projectile 33→3 (-30)` |

默认两局世界总数逐窗单调上升，Jolt 的净增主要来自投石机弹丸及其无名
动画子实体；awake 两局世界总数维持在约 2.51 万附近，净增不再由持续
堆积的弹丸主导。同一窗快照下 Jolt 与 Stock 的总数并不相同：

- 默认末窗 Jolt 比 Stock 多 `4730` 个实体，最大两项为
  `projectile +2366`（4363 vs 1997）与 `<none> +2362`
  （6665 vs 4303）；其余为 `shatterfx +11`、`lightrays_canopy +9`、
  `flower +7`、`inventory -7` 等小差。
- awake 末窗总数只差 `-15`（Jolt 25128 vs Stock 25143），但分布仍不同：
  `oceantree_ripples_short`/`tall` 与 `roots_short`/`tall` 分别以
  `±39` 成对互换，`lightrays_canopy +22`、`<none> -17`、
  `flower -9`、`beefalowool -6`、`shatterfx +5`、`projectile -3`。
  世界总数相近不代表工作集相同。

## 前后半程性能与配对结果

### `soak_compare.py` 全程聚合

| 配对 | 臂 | 共同 ticks | 墙钟 s | 墙钟 TPS | 原生子步 | 物理 ms/子步 | 原生 `step_us_total` s |
|---|---|---:|---:|---:|---:|---:|---:|
| life | stock | 18000 | 993.736 | 18.113 | 36000 | 5.892 | 212.099 |
| life | jolt | 18000 | 1044.211 | 17.238 | 35999 | 2.116 | 76.181 |
| life | Jolt 相对 Stock | 相同 | +50.476 s（+5.08%） | -4.83% | -1 | -64.08% | -135.918 s |
| awake | stock | 18000 | 813.954 | 22.114 | 36001 | 5.853 | 210.709 |
| awake | jolt | 18000 | 713.803 | 25.217 | 36000 | 2.112 | 76.044 |
| awake | Jolt 相对 Stock | 相同 | -100.151 s（-12.30%） | +14.03% | -1 | -63.91% | -134.665 s |

`step_us_per_substep` 按 `soak_compare.py` 的保存子步数加权；
`life-jolt` 与 `awake-stock` 的 ±1 子步边界已在上文单列。

### 前半程 1-3 与后半程 4-6

每半段 9000 ticks；墙钟 TPS = 9000 / 该半段墙钟之和，物理 ms/子步
按该半段 `step_us_total` 总和与实际子步总和计算。

| 臂/半段 | 墙钟 s | 墙钟 TPS | 物理总 s | ms/子步 | 物理 ms/tick |
|---|---:|---:|---:|---:|---:|
| life-stock 1-3 | 495.480 | 18.164 | 119.270 | 6.626 | 13.252 |
| life-stock 4-6 | 498.256 | 18.063 | 92.829 | 5.157 | 10.314 |
| life-jolt 1-3 | 428.920 | 20.983 | 41.144 | 2.286 | 4.572 |
| life-jolt 4-6 | 615.291 | 14.627 | 35.037 | 1.947 | 3.893 |
| awake-jolt 1-3 | 357.582 | 25.169 | 42.189 | 2.344 | 4.688 |
| awake-jolt 4-6 | 356.221 | 25.265 | 33.855 | 1.881 | 3.762 |
| awake-stock 1-3 | 428.838 | 20.987 | 117.863 | 6.548 | 13.096 |
| awake-stock 4-6 | 385.116 | 23.370 | 92.846 | 5.158 | 10.316 |

配对比较：

- **life**：前半程 Jolt 墙钟少 `66.560 s`（-13.43%），TPS
  `20.983` vs `18.164`（+15.52%）；后半程 Jolt 墙钟多
  `117.036 s`（+23.49%），TPS `14.627` vs `18.063`（-19.02%）。
  原生物理仍更快：ms/子步前半程 `2.286` vs `6.626`（-65.50%），
  后半程 `1.947` vs `5.157`（-62.26%）。全程墙钟因此反为 Jolt 慢
  `50.476 s`、TPS 低 4.83%。
- **awake**：前半程 Jolt 墙钟少 `71.256 s`（-16.62%），TPS
  `25.169` vs `20.987`（+19.93%）；后半程仍少 `28.895 s`
  （-7.50%），TPS `25.265` vs `23.370`（+8.11%）。原生物理
  ms/子步前半程 `2.344` vs `6.548`（-64.20%），后半程 `1.881` vs
  `5.158`（-63.53%）。全程墙钟 Jolt 少 `100.151 s`、TPS 高 14.03%。

### 同后端下默认与 awake 的观察差异

- Jolt：默认发射 `4287`、命中 `0`、末窗活动 `4363`、世界净增
  `+8501`、墙钟 `1044.211 s`、TPS `17.238`；awake 发射 `3158`、
  命中 `3158`、末窗活动 `0`、世界净增 `-142`、墙钟 `713.803 s`、
  TPS `25.217`。物理 ms/子步仍约 `2.12`，变化很小。
- Stock：默认发射 `1927`、命中 `0`、末窗活动 `1997`、世界净增
  `+3804`、墙钟 `993.736 s`、TPS `18.113`；awake 发射 `2139`、
  命中 `2155`、末窗活动 `2`、世界净增 `-112`、墙钟 `813.954 s`、
  TPS `22.114`。awake Stock 的发射数反而比默认多 212。
- Jolt 两策略的发射数不同，Stock 两策略的发射数和命中数也不同；
  投石机有目标数在前后窗持续变化。因此这些差值描述的是整套“策略 +
  当前战斗工作集”的观察结果，不能分离为单独的 `SetCanSleep` 因果效果，
  也不能据单轮把 TPS 差异外推为正式性能或 Android 真机结论。

## 原始实体失效、资源与退出

`validated_windows=false` 只因为最初 1504 实体中的 butterfly 离场；
全部 15 类 tracked prefab 中，其余 14 类每窗缺失均为 0：

| 臂 | 窗1 | 窗2 | 窗3 | 窗4 | 窗5 | 窗6 |
|---|---:|---:|---:|---:|---:|---:|
| life-stock butterfly 缺失 | 0 | 1 | 156 | 156 | 156 | 156 |
| life-jolt butterfly 缺失 | 0 | 18 | 156 | 156 | 156 | 156 |
| awake-jolt butterfly 缺失 | 0 | 11 | 156 | 156 | 156 | 156 |
| awake-stock butterfly 缺失 | 0 | 2 | 156 | 156 | 156 | 156 |

窗 6 的 `life` 普查仍可见 4-5 个 butterfly，是因为该普查统计所有当前
实体，包含新生成个体；它不等于最初 156 个 butterfly 仍有存活。该失效
属于原始实体的游戏生命周期，不是物理错误，也不阻塞有效测量。

- 四局均打印 `SOAK_COMPLETE 18000`、`SOAK_QUIT function`、
  `c_shutdown false`、`Ending the sim now!`，随后在 20 秒等待内未自行
  退出。四局均为 `shutdown=game-quit-timeout`、
  `controller_sent_signal=SIGKILL`、`process_exit_code=-9`、
  `normal_process_exit=false`。`soak.py` 因 `validated_windows` 与
  `normal_process_exit` 为假而返回 1，但测量六窗完整有效。
- 从驱动启动到结束的 `total_wall_s`分别为 life-stock `1051.690 s`、
  life-jolt `1103.938 s`、awake-jolt `770.241 s`、awake-stock
  `872.448 s`；`elapsed_window_s` 分别为 `993.737/1044.213/713.805/
  813.957 s`。前者包含启动、预热、测后等待，不等同于测量窗墙钟。
- 测量窗内采样 RSS 范围：life-stock `1034.8-1392.5 MiB`、
  life-jolt `860.4-1299.2 MiB`、awake-jolt `869.3-1280.9 MiB`、
  awake-stock `1001.3-1202.1 MiB`。线程数范围分别为 `74-77`、
  `80-83`、`80-85`、`74-76`。这些是单轮资源观测，不是泄漏结论。

## 原始产物哈希

| 路径 | SHA-256 |
|---|---|
| `builds/life-stock-20261219-a/game.log` | `cb218b7cc99d178d4167a762138dd1cff7413931eda2e0e79c8216826237b077` |
| `builds/life-stock-20261219-a/summary.json` | `494b26337e059f309b0f6445a7fb96618701ece35033f24e332c632765df9f56` |
| `builds/life-stock-20261219-a/samples.jsonl` | `59fe18a04cd30002a5c71e44ec434aaaa30983e902e5505a23068f772060d74e` |
| `builds/life-stock-20261219-a/mapped-text-files.txt` | `8e2b6389fd863eccf19ec71cde0944dc748c6f018ccaec75eaf6d15f3294ae11` |
| `builds/life-jolt-20261219-a/game.log` | `15eab96ad7737412cede9e5d4e3a9a4e064ea39397f49e58be20cdfb653a1b6f` |
| `builds/life-jolt-20261219-a/summary.json` | `e47d10bf7a236d06902e1e386c2e6a61cba268f7deb2d41314e285cbc5beec29` |
| `builds/life-jolt-20261219-a/samples.jsonl` | `11eee4af3a0bc4ada564eb38757b581a4ba1ece9c2aa769f8845243d10d7363d` |
| `builds/life-jolt-20261219-a/mapped-text-files.txt` | `12cce37e77ca43e4b8ab8ef1d4b64df4e0fe05c955b2e0968667df63b8fc7bdf` |
| `builds/life-jolt-20261219-a/soak-compare.json` | `b6e534884db75b81aa92905dbe3ddb89a84a6047a38d622f66688810301774b7` |
| `builds/awake-jolt-20261219-a/game.log` | `514520781995e4070ae7cc198897490b9362089f43be6f1744e0387e2cf9e49b` |
| `builds/awake-jolt-20261219-a/summary.json` | `8d4618bbc4e36cae846071948a2f36d456206160812ca0b2219c5d5c5f41da49` |
| `builds/awake-jolt-20261219-a/samples.jsonl` | `9dc0901a16aa0728400e58392882eb60ff448b28af0b5909749352d0beaf72bc` |
| `builds/awake-jolt-20261219-a/mapped-text-files.txt` | `bcd851263a5239d3b732f6d82d0117b5a27672da146dd3dd3b5f96e7af02202e` |
| `builds/awake-jolt-20261219-a/soak-compare.json` | `d172a8f8fdbc8d5612ee65ec5519c744f97134a31a6134cb7f2f88bf02dfa12c` |
| `builds/awake-stock-20261219-a/game.log` | `8958db7b9d28f230e41fcd91fe960bca749868b8dc9ea6e0b4eff19f999c49ba` |
| `builds/awake-stock-20261219-a/summary.json` | `5793ce306d1a4edac488181ab053d40df735f23056d6957966923cf0e0b0f2eb` |
| `builds/awake-stock-20261219-a/samples.jsonl` | `8ff4e265a80015bdc170a3870689eae658e221de67456bb865278ade6a62db62` |
| `builds/awake-stock-20261219-a/mapped-text-files.txt` | `6dea47e6455d5800efe8523fbfc1ca4539efc92cd8df8d75c487a4dc319e2905` |

## 局限与结论

- **诊断而非正式基准**：只有一次固定顺序的单轮实验，没有随机臂序或重复；
  `life_probe` 包装 Launch/Hit/Cancel 并在每个边界遍历全部实体，存在
  探针开销。该轮没有 frame/work 探针，不能与之前的 work-clock 数字混作
  同口径正式比较。
- **工作集不同**：默认两臂的累计发射数（Stock 1927、Jolt 4287）、
  在途活动、世界净增、prefab 总数和每窗有目标投石机都不同；awake 两臂
  的发射数（Jolt 3158、Stock 2139）、命中数、每窗目标数也不同。默认
  Jolt 后半程墙钟变慢与堆积弹丸同向出现，但不能仅凭本实验断言由某一个
  物理函数或 `SetCanSleep` 导致。
- **生命周期测量边界**：`life` 只在预热末和每 3000 ticks 末尾快照；
  Hit/Cancel 计数是窗口内包装函数调用，但平均命中 ticks 只覆盖有
  `Launch` born tick 的命中样本。`old` 只统计年龄 `>=150` 的活动弹丸，
  awake 两臂在该口径下样本为 0；未直接测量刚体休眠时是否移出物理世界。
- **计数口径**：`hits` 与 `cancels` 在 awake 中为同一事件链，既不能
  相加也不能双减；`animations` 已属于 `<none>`，不能再加到投射物或世界
  总数；`prefab_checks` 只追踪最初 1504 实体，和全量 `life` 普查不同。
  原生子步总数的 ±1 边界差值已保留，未作平滑或隐藏。
- **基线身份**：Stock 是本地重编并带诊断的 Bullet 2.82 夹具，不是 APK
  原版；两局测后均由夹具 `SIGKILL` 终止，不是正常退出证据。上述结论
  只说明这四轮 18000-tick 诊断中可复核的投石机生命周期、工作集变化与
  墙钟/物理观察，不外推长期稳定或 Android 真机性能。
