# 三组投石机唤醒长测（TRIPLE_LONG）

2026-12-19，在 macOS 托管 Android DST 2.3.1 的同一 1504 原点快照上，按
`dst-performance` 技能、`AGENTS.md` 和 `AWAKE_CLEAN.md` 的口径，完成
三组各两轮、共六局的独占串行长测。顺序为：

1. `optimized-r1`
2. `jolt-r1`
3. `stock-r1`
4. `stock-r2`
5. `jolt-r2`
6. `optimized-r2`

每局单进程、单世界、预热 180 ticks、六窗各 3000 ticks，共 18000 ticks。
全部使用 `--measurement-only --protect-player --awake-rocks`，未使用
life/frame/work/flight 探针。下文以 **A = stock、B = jolt、C = optimized**
标注比较对 C/B、B/A、C/A。六局均有效，但这是诊断实验，不是正式发布基准。

## 首次中断与续跑历史

首次执行完成 `optimized-r1`、`jolt-r1`、`stock-r1` 后，在启动
`stock-r2` 前执行 `df -h builds` 得到可用 `3.9 GiB`，严格低于任务规定的
`4 GiB`。当时立即停止并保留全部 r1 输出，没有清理旧目录、没有结束任何
进程、没有重试，也没有创建任何 r2 目录；该中断时的部分报告和证据已保留
在原始运行目录中。

协调员清理空间后，本任务只从尚未运行的 `stock-r2` 继续，按
`stock-r2 → jolt-r2 → optimized-r2` 补完三局，没有重跑 r1。续跑前重新
核对的模块、宿主、快照、脚本和工具哈希与中断前完全一致；同一游戏/工具
快照跨中断未变。中断间隔使六局不是同一连续时间块，因此所有 TPS、p99 和
系统变异的解释仍须考虑两批环境状态差异。

每局启动前的磁盘门禁与独占检查：

| 检查时点 | `df -h builds` 可用 | 游戏/卡死进程检查 | 动作 |
|---|---:|---|---|
| optimized-r1 前 | 4.7 GiB | 无其他进程 | 启动 |
| jolt-r1 前 | 4.3 GiB | 无其他进程 | 启动 |
| stock-r1 前 | 4.0 GiB | 无其他进程 | 启动 |
| stock-r2 首次尝试前 | 3.9 GiB | 无其他进程 | **低于 4 GiB，停报** |
| 清理后续跑 stock-r2 前 | 4.4 GiB | 无其他进程 | 启动 |
| jolt-r2 前 | 4.4 GiB | 无其他进程 | 启动 |
| optimized-r2 前 | 4.3 GiB | 无其他进程 | 启动 |

最后全部结束后 `df -h builds` 剩余 `4.1 GiB`。全程未清理旧目录，未结束
任何他人进程。

## 复现命令与证据身份

每局为 `ORCA_BACKGROUND_LAUNCH=1 python3.12 -B
tests/jolt/tools/soak.py <新目录> --measurement-only --protect-player
--awake-rocks --ticks 18000 --span 3000 --timeout 2400` 加对应组参数；
默认启动 `caffeinate -diu`（未传 `--no-wake`）。实际六局：

```sh
env ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/triple-optimized-r1-20261219-a --arm jolt \
  --module builds/jolt-optimized-v1/libbullet282_stock.so \
  --host builds/jolt-c100-v1/libdj_backend.dylib \
  --measurement-only --protect-player --awake-rocks \
  --ticks 18000 --span 3000 --timeout 2400

env ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/triple-jolt-r1-20261219-a --arm jolt \
  --module builds/jolt-c100-mod-v1/libbullet282_stock.so \
  --host builds/jolt-c100-v1/libdj_backend.dylib \
  --measurement-only --protect-player --awake-rocks \
  --ticks 18000 --span 3000 --timeout 2400

env ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/triple-stock-r1-20261219-a --arm stock \
  --module builds/jolt-soak-stock-mod-v2/libbullet282_stock.so \
  --measurement-only --protect-player --awake-rocks \
  --ticks 18000 --span 3000 --timeout 2400

env ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/triple-stock-r2-20261219-a --arm stock \
  --module builds/jolt-soak-stock-mod-v2/libbullet282_stock.so \
  --measurement-only --protect-player --awake-rocks \
  --ticks 18000 --span 3000 --timeout 2400

env ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/triple-jolt-r2-20261219-a --arm jolt \
  --module builds/jolt-c100-mod-v1/libbullet282_stock.so \
  --host builds/jolt-c100-v1/libdj_backend.dylib \
  --measurement-only --protect-player --awake-rocks \
  --ticks 18000 --span 3000 --timeout 2400

env ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/triple-optimized-r2-20261219-a --arm jolt \
  --module builds/jolt-optimized-v1/libbullet282_stock.so \
  --host builds/jolt-c100-v1/libdj_backend.dylib \
  --measurement-only --protect-player --awake-rocks \
  --ticks 18000 --span 3000 --timeout 2400
```

两个 optimized 局各自运行并通过：

```sh
python3.12 -B tests/jolt/tools/motion_abba.py --optimized \
  builds/triple-optimized-r1-20261219-a
python3.12 -B tests/jolt/tools/motion_abba.py --optimized \
  builds/triple-optimized-r2-20261219-a
```

每轮两种 Jolt 对同轮 stock 各运行一次 `soak_compare.py`，四次均退出 0；
optimized 对 jolt 使用同一归一化定义直接从保存的 summary 计算：

```sh
python3.12 -B tests/jolt/tools/soak_compare.py \
  builds/triple-jolt-r1-20261219-a builds/triple-stock-r1-20261219-a \
  builds/triple-jolt-r1-20261219-a/soak-compare.json
python3.12 -B tests/jolt/tools/soak_compare.py \
  builds/triple-optimized-r1-20261219-a builds/triple-stock-r1-20261219-a \
  builds/triple-optimized-r1-20261219-a/soak-compare.json
python3.12 -B tests/jolt/tools/soak_compare.py \
  builds/triple-jolt-r2-20261219-a builds/triple-stock-r2-20261219-a \
  builds/triple-jolt-r2-20261219-a/soak-compare.json
python3.12 -B tests/jolt/tools/soak_compare.py \
  builds/triple-optimized-r2-20261219-a builds/triple-stock-r2-20261219-a \
  builds/triple-optimized-r2-20261219-a/soak-compare.json
```

| 输入或脚本 | SHA-256 |
|---|---|
| `builds/jolt-optimized-v1/libbullet282_stock.so` | `aaf9ebfdd60b1b4ab8526ddc538d8976873dc58366e55c3e4f3da004066245d9` |
| `builds/jolt-c100-mod-v1/libbullet282_stock.so` | `86fd09d3618fb20615f63e2339778065bc08a3a085a0d645fafbd952502d9888` |
| `builds/jolt-soak-stock-mod-v2/libbullet282_stock.so` | `62d40ee2b6b7268559eb43fa20421ea5e66f0b426e883f6b7f681ef491363e8c` |
| `builds/jolt-c100-v1/libdj_backend.dylib` | `d126f23e334d07851487c07166d4089b50a86542b0d54ebf422422bc0e458fa1` |
| `builds/fixture-v2/world` | `ae1bbb29f98477b9591efef2755ae344a73341a795ece2cedd449a1f684070e5` |
| `macapk-runtime` | `13c44561c4c1f1c90f92f8f155113774535bc736fd8b554cdc44b1b93ae30ff5` |
| DST 2.3.1 APK | `ef07f3211f74145e291475717b5b80e56750b99aca0a53d9e047a8fbc7751aa0` |
| APK 内 `libDontStarve.so` | `72d5ef2ef13b5db14041f897858762f9d7e4d1c89c144e94fd370c3a3f71f478` |
| 六局共同 `soak_script_sha256` | `6bb52c24e309d1031e46d1a1c59b3f632ef77c131520cf01cf4a4abbbac4267c` |
| `tests/jolt/tools/soak.py` | `3f21923a5bc06b2741e30e4b4b1148d5cb6143b75c0ecc3cd926ca171190a065` |
| `tests/jolt/tools/soak.lua` | `b42543d59cae9db1640f9c518b151f49553cbb6a71d82e22e26545ca34d87acb` |
| `tests/jolt/tools/awake_rocks.lua` | `f0b1be1ce20fe70427c06b483e1c292e9f624f757bc9072b554344cd5abf7c51` |
| `tests/jolt/tools/motion_abba.py` | `8e17be8f251424c23a08394400ebe952e5ecc4627341e915b42774fa71c4047e` |
| `tests/jolt/tools/freeze_counts.py` | `cf5e443e54ab73df420a485e7ecf1872ec21730a99ac582d32e0788e15ac83e4` |
| `tests/jolt/tools/soak_compare.py` | `ecb66c61f8c7c7a111c2eebce089ca05f77365f7c01589a4edb0aaba19116b0d` |

六局 summary 的 `git_head` 均为
`9e65e7d8edfae5d65ddc7cc89e029b11871584bd`；本轮未改源码或重编。
Stock 是本地重编 Bullet 2.82 夹具 `jolt-soak-stock-mod-v2` 加统一 Lua
awake hook，不是 APK 原版。Optimized 组使用独立的
`jolt-optimized-v1`，包含持续冻结、额外查询保护/计数及 MotionState
合并计数；普通 jolt 不含这些持续冻结路径与额外计数。

## 六局准入、映射、输入与退出

| 轮-组 | PID | awake_rock_guid | 测量窗秒 s | 驱动总墙钟 s | host_mapped | 输入未变 | 结果 |
|---|---:|---:|---:|---:|---|---|---|
| optimized-r1 | 85352 | 129326 | 717.057 | 779.294 | true | true | 有效 |
| jolt-r1 | 88561 | 128998 | 738.909 | 801.264 | true | true | 有效 |
| stock-r1 | 93709 | 129268 | 803.824 | 863.205 | false | true | 有效 |
| stock-r2 | 1374 | 129351 | 857.844 | 918.636 | false | true | 有效 |
| jolt-r2 | 4251 | 129194 | 725.776 | 784.680 | true | true | 有效 |
| optimized-r2 | 6722 | 129370 | 701.072 | 757.648 | true | true | 有效 |

- 六局均 `measurement_complete=true`、`validated_measurement=true`、
  `inputs_unchanged=true`、`lsof_exit_code=0`、`anomalies=[]`、
  `bounds_diagnostics=[]`；`awake_rocks=true`、`life_probe=false`、
  `frame_probe=false`。均出现 `SOAK_INVINCIBLE true`、预热前
  `JAWAKE_ROCK <awake_rock_guid>`、`SOAK_WARMUP 180` 和
  `Lua 5.1 / function / table / LuaJIT 2.1.ROLLING / false`。
- Stock 两局 text 映射只含 `jolt-soak-stock-mod-v2/libbullet282_stock.so`；
  jolt 两局含 `jolt-c100-mod-v1/libbullet282_stock.so` 与
  `jolt-c100-v1/libdj_backend.dylib`；optimized 两局含
  `jolt-optimized-v1/libbullet282_stock.so` 与同一 Jolt 宿主。
- 四个 Jolt 类局的六窗 `jolt.context` 均为 `"3"`。最终销毁记录：
  optimized-r1 `JCTX 3 JDESTROY 0xa6417fe10 21126 36448`；jolt-r1
  `0xa897f3810 19792 36469`；jolt-r2 `0xc9b2c8610 20890 36584`；
  optimized-r2 `0x90ed5e210 21443 36448`。Stock 两局
  `world_lifecycles=[]`，无 JCTX。
- 六局日志均未命中 `JFREEZE_ERROR`、`J*_ERROR`、`LUA ERROR`、
  `SCRIPT ERROR`、`JBOUNDS`、`DS_PERF_MEASURE_STOP_ERROR`、
  `invalid boat collision` 或脚本 traceback。
- 六局驱动均在游戏测后等待超时后返回 1；游戏进程均为
  `shutdown=game-quit-timeout`、`controller_sent_signal=SIGKILL`、
  `process_exit_code=-9`、`normal_process_exit=false`。六局日志均出现
  `SOAK_COMPLETE 18000`、`SOAK_QUIT function`、`c_shutdown false`。
  这不是正常退出，不阻塞测量有效性。

## 逐窗结果

`wall_p99` 是相邻 `OnWallUpdate` 回调间隔的 p99，`tick_p99` 是世界逻辑
tick 回调间隔的 p99，均不是整窗总墙钟或 CPU 时间。`step s` 是原生
`step_us_total`，`ms/子步` 和 `ms/tick` 使用实际子步加权。

### Round 1

| 轮-组 | 窗 | ticks | wall s | TPS | step s | ms/子步 | ms/tick | wall p99 | tick p99 | 有目标投石机 | 动态/活动刚体 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| optimized-r1 | 1 | 223→3223 | 118.000 | 25.424 | 12.857 | 2.143 | 4.286 | 275.822 | 279.388 | 36 | 1194/1027 |
| optimized-r1 | 2 | 3223→6223 | 124.680 | 24.062 | 10.939 | 1.823 | 3.646 | 290.710 | 291.595 | 25 | 1153/985 |
| optimized-r1 | 3 | 6223→9223 | 122.050 | 24.580 | 8.307 | 1.384 | 2.769 | 286.957 | 287.689 | 20 | 1013/873 |
| optimized-r1 | 4 | 9223→12223 | 120.807 | 24.833 | 7.385 | 1.231 | 2.462 | 287.720 | 289.551 | 16 | 1017/878 |
| optimized-r1 | 5 | 12223→15223 | 115.536 | 25.966 | 6.785 | 1.131 | 2.262 | 283.875 | 291.229 | 10 | 1017/847 |
| optimized-r1 | 6 | 15223→18223 | 115.984 | 25.866 | 6.648 | 1.108 | 2.216 | 288.513 | 295.593 | 8 | 1018/827 |
| jolt-r1 | 1 | 229→3229 | 121.006 | 24.792 | 15.697 | 2.616 | 5.232 | 274.513 | 281.013 | 36 | 1201/1019 |
| jolt-r1 | 2 | 3229→6229 | 121.407 | 24.710 | 14.220 | 2.370 | 4.740 | 287.704 | 288.605 | 36 | 1171/986 |
| jolt-r1 | 3 | 6229→9229 | 125.299 | 23.943 | 13.658 | 2.276 | 4.553 | 290.619 | 291.992 | 30 | 1010/874 |
| jolt-r1 | 4 | 9229→12229 | 129.105 | 23.237 | 12.773 | 2.129 | 4.258 | 293.610 | 295.074 | 22 | 1013/867 |
| jolt-r1 | 5 | 12229→15229 | 122.996 | 24.391 | 11.641 | 1.940 | 3.880 | 292.480 | 294.128 | 14 | 1010/851 |
| jolt-r1 | 6 | 15229→18229 | 119.095 | 25.190 | 10.445 | 1.741 | 3.482 | 293.945 | 295.227 | 12 | 1014/840 |
| stock-r1 | 1 | 254→3254 | 148.498 | 20.202 | 42.722 | 7.120 | 14.241 | 297.058 | 297.142 | 25 | 1183/1091 |
| stock-r1 | 2 | 3254→6254 | 141.396 | 21.217 | 38.893 | 6.482 | 12.964 | 295.731 | 296.051 | 15 | 1166/1068 |
| stock-r1 | 3 | 6254→9254 | 136.061 | 22.049 | 35.310 | 5.885 | 11.770 | 295.258 | 294.525 | 15 | 1010/936 |
| stock-r1 | 4 | 9254→12254 | 131.488 | 22.816 | 32.715 | 5.452 | 10.905 | 294.403 | 293.671 | 14 | 1009/934 |
| stock-r1 | 5 | 12254→15254 | 119.594 | 25.085 | 28.166 | 4.694 | 9.389 | 289.856 | 290.222 | 9 | 1016/939 |
| stock-r1 | 6 | 15254→18254 | 126.786 | 23.662 | 29.510 | 4.918 | 9.837 | 299.622 | 299.805 | 7 | 1017/940 |

### Round 2

| 轮-组 | 窗 | ticks | wall s | TPS | step s | ms/子步 | ms/tick | wall p99 | tick p99 | 有目标投石机 | 动态/活动刚体 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| stock-r2 | 1 | 219→3219 | 152.923 | 19.618 | 43.942 | 7.324 | 14.647 | 297.165 | 297.182 | 25 | 1180/1099 |
| stock-r2 | 2 | 3219→6219 | 145.818 | 20.574 | 39.830 | 6.638 | 13.277 | 292.755 | 292.847 | 21 | 1164/1087 |
| stock-r2 | 3 | 6219→9219 | 138.737 | 21.624 | 36.488 | 6.081 | 12.163 | 290.039 | 289.673 | 15 | 1014/946 |
| stock-r2 | 4 | 9219→12219 | 134.255 | 22.346 | 34.072 | 5.679 | 11.357 | 290.497 | 290.405 | 10 | 1012/945 |
| stock-r2 | 5 | 12219→15219 | 126.305 | 23.752 | 31.022 | 5.170 | 10.341 | 289.917 | 289.978 | 6 | 1012/945 |
| stock-r2 | 6 | 15219→18219 | 159.805 | 18.773 | 38.091 | 6.349 | 12.697 | 399.414 | 396.301 | 5 | 1015/937 |
| jolt-r2 | 1 | 290→3290 | 122.048 | 24.580 | 17.361 | 2.894 | 5.787 | 287.037 | 289.312 | 36 | 1194/1025 |
| jolt-r2 | 2 | 3290→6290 | 130.368 | 23.012 | 17.211 | 2.868 | 5.737 | 292.603 | 293.015 | 27 | 1188/995 |
| jolt-r2 | 3 | 6290→9290 | 122.247 | 24.541 | 13.162 | 2.194 | 4.387 | 290.497 | 289.948 | 24 | 1014/846 |
| jolt-r2 | 4 | 9290→12290 | 119.604 | 25.083 | 11.365 | 1.894 | 3.788 | 288.483 | 290.527 | 15 | 1019/873 |
| jolt-r2 | 5 | 12290→15290 | 113.970 | 26.323 | 10.526 | 1.754 | 3.509 | 283.081 | 288.391 | 8 | 1023/848 |
| jolt-r2 | 6 | 15290→18290 | 117.539 | 25.524 | 11.136 | 1.856 | 3.712 | 289.673 | 290.588 | 6 | 1028/826 |
| optimized-r2 | 1 | 223→3223 | 113.131 | 26.518 | 10.742 | 1.791 | 3.581 | 67.909 | 271.643 | 35 | 1195/1024 |
| optimized-r2 | 2 | 3223→6223 | 119.345 | 25.137 | 9.818 | 1.636 | 3.273 | 283.600 | 286.560 | 33 | 1151/951 |
| optimized-r2 | 3 | 6223→9223 | 119.620 | 25.079 | 8.734 | 1.455 | 2.911 | 282.166 | 285.416 | 28 | 1017/875 |
| optimized-r2 | 4 | 9223→12223 | 119.137 | 25.181 | 7.713 | 1.286 | 2.571 | 285.004 | 285.645 | 20 | 1020/859 |
| optimized-r2 | 5 | 12223→15223 | 113.814 | 26.359 | 7.033 | 1.172 | 2.344 | 274.841 | 285.339 | 16 | 1021/866 |
| optimized-r2 | 6 | 15223→18223 | 116.025 | 25.856 | 6.895 | 1.149 | 2.298 | 282.227 | 288.086 | 15 | 1027/853 |

原生子步边界未全部恰为 36000：optimized-r1 六窗均 6000、总 36000；
optimized-r2 窗 1/4 为 5999、窗 3 为 6001、总 35999；jolt-r2 窗 5 为
6001、总 36001；jolt-r1 与 Stock 两局均为 36000。每窗 tick 仍恰为 3000，
全部窗口有效；以下物理加权均使用保存的实际子步总数，未平滑。

两个尾部分布离群值保留：stock-r2 窗 6 的 wall p99 `399.414 ms`、tick p99
`396.301 ms` 且 TPS 降至 `18.773`；optimized-r2 窗 1 wall p99
`67.909 ms` 而 tick p99 仍 `271.643 ms`。前者显著拉低 Stock r2，后者
压低 optimized 的 wall p99 范围；它们不是功能校验失败，也未从任何汇总中
移除。

## 每局与两轮合并汇总

`总 tick / 总窗秒` 使用各局/各轮实际 `observed_wall_s` 之和，而不是窗口
TPS 简单平均；`ms/子步` 与 `ms/tick` 按保存的实际子步/tick 加权。

| 轮-组 | 总 ticks | 总窗墙钟 s | 加权 TPS | 子步 | 加权 ms/子步 | 物理 ms/tick | 总 step s | wall p99 范围 ms | tick p99 范围 ms | 目标投石机范围 | 动态/活动刚体范围 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| optimized-r1 | 18000 | 717.056 | 25.103 | 36000 | 1.4700 | 2.9400 | 52.921 | 275.822-290.710 | 279.388-295.593 | 8-36 | 1013-1194 / 827-1027 |
| jolt-r1 | 18000 | 738.908 | 24.360 | 36000 | 2.1787 | 4.3575 | 78.435 | 274.513-293.945 | 281.013-295.227 | 12-36 | 1010-1201 / 840-1019 |
| stock-r1 | 18000 | 803.823 | 22.393 | 36000 | 5.7588 | 11.5175 | 207.316 | 289.856-299.622 | 290.222-299.805 | 7-25 | 1009-1183 / 934-1091 |
| stock-r2 | 18000 | 857.842 | 20.983 | 36000 | 6.2068 | 12.4136 | 223.446 | 289.917-399.414 | 289.673-396.301 | 5-25 | 1012-1180 / 937-1099 |
| jolt-r2 | 18000 | 725.775 | 24.801 | 36001 | 2.2433 | 4.4867 | 80.760 | 283.081-292.603 | 288.391-293.014 | 6-36 | 1014-1194 / 826-1025 |
| optimized-r2 | 18000 | 701.071 | 25.675 | 35999 | 1.4149 | 2.8297 | 50.935 | 67.909-285.004 | 271.643-288.086 | 15-35 | 1017-1195 / 853-1024 |

两轮合并（各 36000 ticks）：

| 组 | 总 ticks | 总窗墙钟 s | 加权 TPS | 子步 | 加权 ms/子步 | 物理 ms/tick | 总 step s | wall p99 范围 ms | tick p99 范围 ms | 目标投石机总范围 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| A = stock | 36000 | 1661.665 | 21.665 | 72000 | 5.9828 | 11.9656 | 430.761 | 289.856-399.414 | 289.673-396.301 | 5-25 |
| B = jolt | 36000 | 1464.683 | 24.579 | 72001 | 2.2110 | 4.4221 | 159.195 | 274.513-293.945 | 281.013-295.227 | 6-36 |
| C = optimized | 36000 | 1418.127 | 25.386 | 71999 | 1.4425 | 2.8849 | 103.856 | 67.909-290.710 | 271.643-295.593 | 8-36 |

两轮同组波动：Stock TPS `22.393→20.983`（极差 `1.410`）、ms/子步
`5.7588→6.2068`（极差 `0.4481`）；Jolt TPS `24.360→24.801`
（极差 `0.441`）、ms/子步 `2.1787→2.2433`（极差 `0.0645`）；
Optimized TPS `25.103→25.675`（极差 `0.572`）、ms/子步
`1.4700→1.4149`（极差 `0.0551`）。wall/tick p99 的波动由上述尾部离群窗
显著放大。

## C/B、B/A、C/A 两轮与合并比较

每格依次给出墙钟差（百分比）、TPS 差（百分比）、加权物理 ms/子步差
（百分比）；负墙钟/负物理耗时和正 TPS 表示前者更快。C/A 为 optimized
对 stock，B/A 为 jolt 对 stock，C/B 为 optimized 对 jolt。

| 范围 | 比较 | 墙钟差 s | TPS 差 | 物理 ms/子步差 | 物理总 s 差 |
|---|---|---:|---:|---:|---:|
| r1 | B/A | -64.915（-8.08%） | +1.967（+8.79%） | -3.5800（-62.17%） | -128.881 |
| r1 | C/B | -21.852（-2.96%） | +0.742（+3.05%） | -0.7087（-32.53%） | -25.514 |
| r1 | C/A | -86.767（-10.79%） | +2.710（+12.10%） | -4.2887（-74.47%） | -154.395 |
| r2 | B/A | -132.067（-15.40%） | +3.818（+18.20%） | -3.9635（-63.86%） | -142.685 |
| r2 | C/B | -24.704（-3.40%） | +0.874（+3.52%） | -0.8284（-36.93%） | -29.825 |
| r2 | C/A | -156.771（-18.28%） | +4.692（+22.36%） | -4.7919（-77.20%） | -172.511 |
| **两轮合并** | **B/A** | **-196.982（-11.85%）** | **+2.914（+13.45%）** | **-3.7718（-63.04%）** | **-271.566** |
| **两轮合并** | **C/B** | **-46.556（-3.18%）** | **+0.807（+3.28%）** | **-0.7685（-34.76%）** | **-55.339** |
| **两轮合并** | **C/A** | **-243.538（-14.66%）** | **+3.721（+17.17%）** | **-4.5403（-75.89%）** | **-326.905** |

两轮效应波动：

- **B/A**：TPS 优势 `+8.79%` 至 `+18.20%`，墙钟缩短 `8.08%` 至
  `15.40%`，物理 ms/子步降低 `62.17%` 至 `63.86%`；合并值为
  `+13.45%`、`-11.85%`、`-63.04%`。
- **C/B**：TPS 优势 `+3.05%` 至 `+3.52%`，墙钟缩短 `2.96%` 至
  `3.40%`，物理 ms/子步降低 `32.53%` 至 `36.93%`；合并值为
  `+3.28%`、`-3.18%`、`-34.76%`。
- **C/A**：TPS 优势 `+12.10%` 至 `+22.36%`，墙钟缩短 `10.79%` 至
  `18.28%`，物理 ms/子步降低 `74.47%` 至 `77.20%`；合并值为
  `+17.17%`、`-14.66%`、`-75.89%`。

逐窗方向与 p99：

- B/A 的 TPS 在 12 个配对窗中 11 个更高；唯一例外是 jolt-r1 窗 5
  （TPS -2.77%）。C/B 的 TPS 也在 11/12 个窗口更高；唯一例外是
  optimized-r1 窗 2（TPS -2.62%）。C/A 在全部 12 个窗口 TPS 都更高。
- wall p99 的配对差范围：C/A `-229.256` 至 `-5.020 ms`，12/12 窗
  optimized 更低；B/A `-109.741` 至 `+2.625 ms`，10/12 窗 jolt 更低；
  C/B `-219.128` 至 `+3.006 ms`，10/12 窗 optimized 更低。
- p99 极值高度依赖两个离群窗：r2 stock 窗 6 的 399.414 ms 与 r2
  optimized 窗 1 的 67.909 ms。p99 是逐窗分位数，不是全程合并分布；
  两轮只有每臂两次独立样本，不能据此给出正式置信区间。

## 工作量差异与解释边界

- **未直接测量弹丸发射/命中数**：本任务沿用 `AWAKE_CLEAN` 的无 life
  probe 口径，只记录首次 `JAWAKE_ROCK <GUID>`，没有 `JLIFE` 行，故无法
  证明三组实际发射、命中、取消与在途库存相同。
- **可见工作集不同**：`catapults_with_target` 逐窗值见上表。合并范围：
  A `5-25`、B `6-36`、C `8-36`。活动刚体范围 A `934-1099`、
  B `826-1025`、C `827-1027`；动态刚体约 `1009-1201`。不同后端对
  active/sleep 的计数口径和实际战斗状态都不同，不能把墙钟/物理差值全部
  归给单一优化。
- **Optimized 的额外成本与保护**：optimized 组不仅有 MotionState 合并，
  还启用了持续宽相冻结、每调用查询保护和 `JMAB` 计数。因此 C/B 的差值
  是这一整套构建相对普通 jolt 的观测结果，不能把它单独称为 MotionState
  合并的纯收益；其保护/计数开销已包含在 C 的墙钟和物理计时中。
- **Stock 身份**：A 是本地重编的 Bullet 2.82 夹具，不是 APK 原版；
  所有 Jolt 组均使用同一 C100 宿主；三组共享相同快照、种子、预热、tick
  边界和 `awake_rocks.lua`。仍然只有两轮、两次执行顺序，中断间隙与
  performance outliers 使结论仅供诊断。

## optimized 合并覆盖、补写与持续冻结验证

两个 optimized 局分别运行 `motion_abba.py --optimized` 均退出 0，并调用
`freeze_counts.analyze(..., continuous=True, windows=6)` 校验六窗连续
冻结与末窗恢复。两局都输出 `validated_windows False`、
`non_butterfly_intact True`；只有 butterfly 缺失。

`JMAB` 的 `覆盖(saved)` 表示下一次同步时用新值覆盖尚未写出的中间值；
`补写(rescued)` 表示对象已不再发布时把旧暂存变换补写到 MotionState。
六窗均满足 `zero+final=calls`、`middle+final=steps` 与
`saved+rescued=arm*mid`，optimized 组 `arm=1` 且所有窗口均有实际覆盖
写入：

| optimized 轮 | steps | calls | zero | middle | final | mid | 覆盖(saved) | 补写(rescued) | 覆盖率 | setters | motion us/步 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| r1 | 36000 | 20810 | 0 | 15190 | 20810 | 13714348 | 13619929 | 94419 | 99.312% | 18536259 | 320.038 |
| r2 | 35999 | 21120 | 0 | 14879 | 21120 | 13510449 | 13428639 | 81810 | 99.394% | 18996421 | 320.867 |
| **两轮合计** | **71999** | **41930** | **0** | **30069** | **41930** | **27224797** | **27048568** | **176229** | **99.353%** | **37532680** | **320.453** |

- r1 六窗覆盖率范围 `99.173%-99.519%`，补写率 `0.481%-0.827%`；
  r2 六窗覆盖率范围 `99.261%-99.593%`，补写率 `0.407%-0.739%`。
  两轮没有零步调用，所有中间同步机会均被覆盖或补写闭合。
- `motion_abba.py --optimized` 的加权结果：r1 物理步
  `1470.021 us/子步`、solve `854.604 us/子步`、TPS `25.103`；
  r2 物理步 `1414.897 us/子步`、solve `814.021 us/子步`、TPS
  `25.675`。两局末窗恢复正控分别 `0.759 ms` 与 `0.955 ms`；
  r1 配对缓存 `4649/4606/4593/4593/4593/4593`，r2
  `4602/4554/4548/4548/4521/4502`，均由连续冻结校验器验证。
- 覆盖/补写计数和查询保护本身也消耗时间；表中 `motion us/步` 包含
  遍历、暂存、检查与 setter，且已计入整个物理步，不能把它再额外叠加。

## 实体缺失、异常与退出

六局均只允许原始 `butterfly` 离场，其余 14 类 prefab 每窗缺失均为 0：

| 臂 | 窗1 | 窗2 | 窗3 | 窗4 | 窗5 | 窗6 |
|---|---:|---:|---:|---:|---:|---:|
| optimized-r1 | 0 | 23 | 155 | 156 | 156 | 156 |
| jolt-r1 | 0 | 6 | 156 | 156 | 156 | 156 |
| stock-r1 | 0 | 10 | 156 | 156 | 156 | 156 |
| stock-r2 | 0 | 13 | 155 | 156 | 156 | 156 |
| jolt-r2 | 0 | 3 | 156 | 156 | 156 | 156 |
| optimized-r2 | 0 | 25 | 154 | 154 | 154 | 154 |

`validated_windows=false` 只由上述 butterfly 缺失导致，
`validated_measurement=true`、输入与宿主验证均通过。所有
`anomalies=[]`、`bounds_diagnostics=[]`，日志无 `JFREEZE_ERROR`、
`J*_ERROR`、Lua/script 错误、bounds，测量期间无世界重置；启动早期
实例重启属于 fixture 初始化，不计入测量异常。六局均以
`game-quit-timeout` 结束，游戏进程 `-9`，驱动返回 1；不是正常退出。

## 原始产物哈希

每个局目录的 `game.log`、`summary.json`、`samples.jsonl`、
`mapped-text-files.txt`，以及 jolt/optimized r1/r2 的
`soak-compare.json`：

| 路径 | SHA-256 |
|---|---|
| `builds/triple-optimized-r1-20261219-a/game.log` | `d5ef51ff997b57ef726eabe0be95146e7ac9ddad91d664f7108075ba7ff9af01` |
| `builds/triple-optimized-r1-20261219-a/summary.json` | `9f80a867e6626f5cfcbeed397258baaae70d369c8bd2bf0090ceeaece7ab2158` |
| `builds/triple-optimized-r1-20261219-a/samples.jsonl` | `c5e243bff4e7ddcde25332d95302d94bca82ecbbc995dfa4957951a1356fe42c` |
| `builds/triple-optimized-r1-20261219-a/mapped-text-files.txt` | `402e469a8003148039d228645a3cb521676c194942ac91106f17b4ad77a2ad8f` |
| `builds/triple-optimized-r1-20261219-a/soak-compare.json` | `8c145661b5d71752c8d7f22419d8bee979192f5d15e3c45c1f1ef2145a8ae08d` |
| `builds/triple-jolt-r1-20261219-a/game.log` | `bf5cc15fd87540bac8231d5b127e0e7e5d3a7570739154af564f71a9dcd75986` |
| `builds/triple-jolt-r1-20261219-a/summary.json` | `7561bea63e71cc31571b9a7f5fe80b5c9a04e5a8c65344d47b10a14798a257a2` |
| `builds/triple-jolt-r1-20261219-a/samples.jsonl` | `6ab65901fa23751797dca48829f7d9828d6b53adec8ea5cae8ab15aefae1ba4d` |
| `builds/triple-jolt-r1-20261219-a/mapped-text-files.txt` | `649e3b1ef18e8b327faddf300bad76aa92da3f43f4e967a90a7b366774b60fd5` |
| `builds/triple-jolt-r1-20261219-a/soak-compare.json` | `ef0b42cbeba4b0f09f1da6d9bdda3f072e7706ed3d7fc9b2c9d8ed23d4c2dff5` |
| `builds/triple-stock-r1-20261219-a/game.log` | `f8e498065c89000413488553ab11020e05361a321b21f9fdf363c92b7e2c5cd7` |
| `builds/triple-stock-r1-20261219-a/summary.json` | `c22e21ff6af2bb753486e20aaeeeffab2eafb5870d16fd978fcf3ee1ca1db968` |
| `builds/triple-stock-r1-20261219-a/samples.jsonl` | `ccb067b373a37b2aef03567f7a961710dfcbbdcd11f62c15f31da69371456829` |
| `builds/triple-stock-r1-20261219-a/mapped-text-files.txt` | `ff1edc69b7e46e463298b8503985b29659fa39de322026e0b44ae7d55ca523d6` |
| `builds/triple-stock-r2-20261219-a/game.log` | `1428b5a9bb3f87aba3cb118cc330e2da5a8fd2f54f74695b6964d89199b82212` |
| `builds/triple-stock-r2-20261219-a/summary.json` | `48da88fc3802d3e688ebbd4a1336be0c4810baaa17b718d2b5ea37ec6b4e07a7` |
| `builds/triple-stock-r2-20261219-a/samples.jsonl` | `17518d6bba9fea987ad0d6eb7228b26ed781d4dfd9af00e2b22e7865847512b9` |
| `builds/triple-stock-r2-20261219-a/mapped-text-files.txt` | `655e0163be2413dfc694313e8ab1303125291018948e99d9935abb43daabc4fe` |
| `builds/triple-jolt-r2-20261219-a/game.log` | `bd648a2da8f53acdf905653704b865cc8a29cb2959da85d29bee4693e7277bfd` |
| `builds/triple-jolt-r2-20261219-a/summary.json` | `7a0c04d304131f053aeebe9d1bd4dd11a56f45497acfb49550c40d33744c88bc` |
| `builds/triple-jolt-r2-20261219-a/samples.jsonl` | `ad4ab955b4c83bef7c9d58d81586c3aa6dbd6ac781b00f2595b85cca437d5792` |
| `builds/triple-jolt-r2-20261219-a/mapped-text-files.txt` | `03fe05bea87ce627440d50fda7de4c452b4fe3f23e203a5b193465e695e6cdee` |
| `builds/triple-jolt-r2-20261219-a/soak-compare.json` | `32c2486e6041a7a4cbcb1235e7ad54c9bab5aa65f363a7701c830e102381bbb2` |
| `builds/triple-optimized-r2-20261219-a/game.log` | `a16424c596e2c50ee826d3fb3eb4a495aa83c4fc147942ffe12e90e278764a15` |
| `builds/triple-optimized-r2-20261219-a/summary.json` | `5153d2a1de8256332782a6186bf0dca364be4c5b7c3f39c0da7c082666f38533` |
| `builds/triple-optimized-r2-20261219-a/samples.jsonl` | `6dadabad495c604a3c3f270732f3a3ec689b18d543acc15fdb215d9ca3aa64d1` |
| `builds/triple-optimized-r2-20261219-a/mapped-text-files.txt` | `98249766237254fd9e608e51afbf5453c2d10317877ff4d8dc519533067b2e64` |
| `builds/triple-optimized-r2-20261219-a/soak-compare.json` | `6d9e02987d002871051e85827142fb3646a887363b21409600666d988c28d267` |

## 局限与结论

- **两轮合并是描述性加权**：TPS 为 36000 ticks 除以两局窗墙钟之和，
  物理为两局 `step_us_total` 之和除以实际子步之和；这给较长/较多子步的
  局更大权重，不等于两轮几何平均，也不提供置信区间。
- **性能波动是真实的**：Stock 第二轮的窗 6 尾部停顿使其中位/均值外的
  p99 明显抬升；Optimized 第二轮窗 1 的 wall p99 异常低而 tick p99
  仍高。两轮效应范围因此较宽，不能只摘取最好一轮或忽略离群窗口。
- **工作集不等价**：三组的目标投石机数、活动/休眠刚体均不同，且没有
  life probe 可直接核对发射/命中。因此结果支持“在这六次带 awake hook
  的 1500+ 实体世界运行中 C/B、B/A、C/A 的墙钟与物理指标方向”，不支持
  对全部游戏场景或正式发布性能的因果外推。
- **测量是可复核诊断**：六局均有效、输入/宿主/脚本哈希通过、两次
  optimized motion 校验与四次 `soak_compare.py` 通过、无功能异常；
  但全部测后均为驱动 1/游戏 -9 超时，Stock 为本地重编夹具，且中途发生
  3.9 GiB 磁盘门禁中断后按规则续跑。上述局限不影响原始证据保留。
