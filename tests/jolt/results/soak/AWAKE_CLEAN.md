# 无探针投石机唤醒策略两轮 ABBA 诊断（AWAKE_CLEAN）

2026-12-19，在 macOS 托管 Android DST 2.3.1 的同一 1504 原点快照上，按
`dst-performance` 技能、项目 `AGENTS.md` 和 `LIFE_LONG.md` 的口径，独占
串行完成两轮 `--awake-rocks` 长测，顺序为 ABBA：

1. `stock-r1`
2. `jolt-r1`
3. `jolt-r2`
4. `stock-r2`

每局单进程、单世界、预热 180 ticks、六窗各 3000 ticks，共 18000 ticks。
四局均使用 `--measurement-only --protect-player --awake-rocks`，未使用
`--life-probe`、`--frame-probe`、`--work-clock` 或 flight 录制。
`awake_rocks.lua` 是唯一新增运行期 hook：它只在
`winona_catapult_projectile` 的 `complexprojectile:Launch` 调用
`entity:SetCanSleep(false)`，并在预热首次命中时打印一次 `JAWAKE_ROCK`；
不记录发射/命中总量、实体总数或逐窗生命周期。

**这是无生命周期/阶段探针的两轮诊断，不是正式发布基准。** 四局均
`measurement_complete=true`、`validated_measurement=true`、
`inputs_unchanged=true`、`anomalies=[]`、`bounds_diagnostics=[]`，六窗
完整；四局测后均在 `c_shutdown(false)` 后退出等待超时，由夹具 `SIGKILL`
得到进程码 `-9`，不视为正常退出。

## 磁盘门禁、复现命令与证据身份

每局启动前均执行 `df -h builds`，要求可用空间不少于 4 GiB；四次结果均
满足，且没有清理任何旧目录：

| 启动前检查 | 可用空间 | 是否允许启动 |
|---|---:|---|
| stock-r1 前 | 7.0 GiB | 是 |
| jolt-r1 前 | 6.9 GiB | 是 |
| jolt-r2 前 | 6.9 GiB | 是 |
| stock-r2 前 | 6.7 GiB | 是 |

四局均设置 `ORCA_BACKGROUND_LAUNCH=1`，`soak.py` 默认启动
`caffeinate -diu`（未传 `--no-wake`），均使用 `python3.12 -B`。实际命令：

```sh
env ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/awake-clean-stock-r1-20261219-a --arm stock \
  --module builds/jolt-soak-stock-mod-v2/libbullet282_stock.so \
  --measurement-only --protect-player --awake-rocks \
  --ticks 18000 --span 3000 --timeout 2400

env ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/awake-clean-jolt-r1-20261219-a --arm jolt \
  --module builds/jolt-c100-mod-v1/libbullet282_stock.so \
  --host builds/jolt-c100-v1/libdj_backend.dylib \
  --measurement-only --protect-player --awake-rocks \
  --ticks 18000 --span 3000 --timeout 2400

env ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/awake-clean-jolt-r2-20261219-a --arm jolt \
  --module builds/jolt-c100-mod-v1/libbullet282_stock.so \
  --host builds/jolt-c100-v1/libdj_backend.dylib \
  --measurement-only --protect-player --awake-rocks \
  --ticks 18000 --span 3000 --timeout 2400

env ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/awake-clean-stock-r2-20261219-a --arm stock \
  --module builds/jolt-soak-stock-mod-v2/libbullet282_stock.so \
  --measurement-only --protect-player --awake-rocks \
  --ticks 18000 --span 3000 --timeout 2400

python3.12 -B tests/jolt/tools/soak_compare.py \
  builds/awake-clean-jolt-r1-20261219-a \
  builds/awake-clean-stock-r1-20261219-a \
  builds/awake-clean-jolt-r1-20261219-a/soak-compare.json

python3.12 -B tests/jolt/tools/soak_compare.py \
  builds/awake-clean-jolt-r2-20261219-a \
  builds/awake-clean-stock-r2-20261219-a \
  builds/awake-clean-jolt-r2-20261219-a/soak-compare.json
```

两次 `soak_compare.py` 均退出码 0，确认共同完整有效窗为 1-6、
`awake_rocks=true`、`life_probe=false`、`frame_probe=false`、各轮
`soak_script_sha256` 相同、Stock/Jolt 宿主映射正确、输入及场景身份一致、
六窗连续且 Jolt 测量上下文一致。

| 输入或脚本 | SHA-256 |
|---|---|
| `builds/jolt-soak-stock-mod-v2/libbullet282_stock.so` | `62d40ee2b6b7268559eb43fa20421ea5e66f0b426e883f6b7f681ef491363e8c` |
| `builds/jolt-c100-mod-v1/libbullet282_stock.so` | `86fd09d3618fb20615f63e2339778065bc08a3a085a0d645fafbd952502d9888` |
| `builds/jolt-c100-v1/libdj_backend.dylib` | `d126f23e334d07851487c07166d4089b50a86542b0d54ebf422422bc0e458fa1` |
| `builds/fixture-v2/world` | `ae1bbb29f98477b9591efef2755ae344a73341a795ece2cedd449a1f684070e5` |
| `macapk-runtime` | `13c44561c4c1f1c90f92f8f155113774535bc736fd8b554cdc44b1b93ae30ff5` |
| DST 2.3.1 APK | `ef07f3211f74145e291475717b5b80e56750b99aca0a53d9e047a8fbc7751aa0` |
| APK 内 `libDontStarve.so` | `72d5ef2ef13b5db14041f897858762f9d7e4d1c89c144e94fd370c3a3f71f478` |
| 四局共同 `soak_script_sha256` | `6bb52c24e309d1031e46d1a1c59b3f632ef77c131520cf01cf4a4abbbac4267c` |
| `tests/jolt/tools/soak.py` | `3f21923a5bc06b2741e30e4b4b1148d5cb6143b75c0ecc3cd926ca171190a065` |
| `tests/jolt/tools/soak.lua` | `b42543d59cae9db1640f9c518b151f49553cbb6a71d82e22e26545ca34d87acb` |
| `tests/jolt/tools/awake_rocks.lua` | `f0b1be1ce20fe70427c06b483e1c292e9f624f757bc9072b554344cd5abf7c51` |
| `tests/jolt/tools/soak_compare.py` | `ecb66c61f8c7c7a111c2eebce089ca05f77365f7c01589a4edb0aaba19116b0d` |

Stock 两局映射的是本地重编的 Bullet 2.82 夹具（awake hook 由两臂共同的 Lua 脚本安装）
`jolt-soak-stock-mod-v2`，不含 Jolt 宿主，不是 APK 自带 Bullet 原版。
四局 summary 的 `git_head` 均为
`9e65e7d8edfae5d65ddc7cc89e029b11871584bd`；本轮未改代码或重编。

## 每局准入、awake 凭据、世界映射与退出

| 轮/臂 | PID | awake_rock_guid | 记录位置 | host_mapped | 六窗上下文 | 输入未变 | 结果 |
|---|---:|---:|---|---|---|---|---|
| r1-stock | 18608 | 129228 | 日志 20390，先于 WARMUP 20614 | false | 无 JCTX，仅 Stock 模块 | true | 有效 |
| r1-jolt | 20212 | 129310 | 日志 20305，先于 WARMUP 20521 | true | 六窗均为 JCTX 3 | true | 有效 |
| r2-jolt | 23479 | 129392 | 日志 20317，先于 WARMUP 20507 | true | 六窗均为 JCTX 3 | true | 有效 |
| r2-stock | 25383 | 129493 | 日志 20301，先于 WARMUP 20516 | false | 无 JCTX，仅 Stock 模块 | true | 有效 |

- 四局均在预热前出现 `JAWAKE_ROCK <GUID>`，且 `soak.py` 提取到该行并写入
  summary 的整数字段 `awake_rock_guid`；每局的 summary 值与日志完全
  相同。GUID 随新进程/GUID 分配变化，不要求跨局相等。
- 四局 summary 均为 `awake_rocks=true`、`life_probe=false`、
  `frame_probe=false`、`work_clock_sha256=null`，window 对象均没有
  `life`、`frame`、`work` 字段，确认没有生命周期/阶段/线程时钟探针。
- 四局均出现 `DS_WORLD_REPLAYED D9A8E0CB75A7AFC8 2379383`、
  `DS_WORLD_ACTIVE ... 123456 0 0`、`SOAK_INVINCIBLE true` 和
  `SOAK_WARMUP 180 Lua 5.1 function table LuaJIT 2.1.ROLLING false`。
  `SOAK_WARMUP` 表明 `jit.status()` 为 false；四局为同一自报 VM 口径。
- 四局 `lsof_exit_code=0`。Stock text 映射仅含
  `jolt-soak-stock-mod-v2/libbullet282_stock.so`；Jolt text 映射同时包含
  `jolt-c100-mod-v1/libbullet282_stock.so` 与
  `jolt-c100-v1/libdj_backend.dylib`。
- Jolt 两局六窗的 `jolt.context` 均为 `"3"`；r1 在末窗后出现
  `JCTX 3 JDESTROY 0x7dcff1810 20253 36448`，r2 出现
  `JCTX 3 JDESTROY 0xaad9d6410 20485 36441`。Stock 两局
  `world_lifecycles=[]`，无 Jolt 上下文。
- 四局窗口内均未命中 `J*_ERROR`、`LUA ERROR`、`SCRIPT ERROR`、
  `JBOUNDS`、`DS_PERF_MEASURE_STOP_ERROR`、`invalid boat collision`
  或脚本 traceback。
- 四局 `shutdown=game-quit-timeout`、`controller_sent_signal=SIGKILL`、
  `process_exit_code=-9`、`normal_process_exit=false`；日志均打印
  `SOAK_COMPLETE 18000`、`SOAK_QUIT function`、`c_shutdown false`、
  `Ending the sim now!`。`soak.py` 因 `normal_process_exit` 与
  `validated_windows` 为假返回 1，但六窗测量有效。

## 逐窗墙钟、物理耗时、p99 与工作状态

`墙钟 s` 为 `BEGIN` 到 `END`，`墙钟 TPS = 3000 / 墙钟 s`；
`p99 ms` 取自每窗游戏 `metrics.wall_p99_ms`，是相邻 `OnWallUpdate` 回调间隔的
p99，不是整窗总墙钟。`step 总 s`、`ms/子步`、`ms/tick` 为原生物理累计
计数器的三种等价归一化。`动态/活动刚体` 来自各窗原生 `world_*_bodies`。

| 轮/臂 | 窗 | ticks | 墙钟 s | 墙钟 TPS | step 总 s | ms/子步 | ms/tick | p99 ms | 有目标投石机 | 存活/缺失 | 动态/活动刚体 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| r1-stock | 1 | 280→3280 | 148.410 | 20.214 | 43.621 | 7.270 | 14.540 | 300.659 | 23 | 1504/0 | 1183/1093 |
| r1-stock | 2 | 3280→6280 | 139.385 | 21.523 | 38.825 | 6.471 | 12.942 | 298.782 | 14 | 1497/7 | 1171/1078 |
| r1-stock | 3 | 6280→9280 | 130.227 | 23.037 | 33.760 | 5.627 | 11.253 | 294.464 | 10 | 1350/154 | 1008/947 |
| r1-stock | 4 | 9280→12280 | 127.993 | 23.439 | 31.845 | 5.308 | 10.615 | 292.603 | 8 | 1350/154 | 1014/942 |
| r1-stock | 5 | 12280→15280 | 120.999 | 24.794 | 29.869 | 4.978 | 9.956 | 292.358 | 6 | 1349/155 | 1018/943 |
| r1-stock | 6 | 15280→18280 | 128.225 | 23.396 | 31.658 | 5.276 | 10.553 | 298.645 | 5 | 1349/155 | 1020/946 |
| r1-jolt | 1 | 221→3221 | 121.692 | 24.652 | 15.848 | 2.641 | 5.283 | 281.752 | 37 | 1504/0 | 1202/1030 |
| r1-jolt | 2 | 3221→6221 | 129.996 | 23.078 | 15.462 | 2.577 | 5.154 | 292.908 | 27 | 1499/5 | 1175/988 |
| r1-jolt | 3 | 6221→9221 | 124.378 | 24.120 | 12.765 | 2.128 | 4.255 | 291.321 | 15 | 1349/155 | 1012/870 |
| r1-jolt | 4 | 9221→12221 | 121.313 | 24.729 | 11.866 | 1.978 | 3.955 | 291.931 | 11 | 1349/155 | 1013/860 |
| r1-jolt | 5 | 12221→15221 | 115.948 | 25.874 | 10.981 | 1.830 | 3.660 | 286.438 | 7 | 1349/155 | 1011/829 |
| r1-jolt | 6 | 15221→18221 | 120.565 | 24.883 | 11.956 | 1.993 | 3.985 | 299.500 | 5 | 1348/156 | 1019/819 |
| r2-jolt | 1 | 216→3216 | 114.520 | 26.196 | 14.762 | 2.460 | 4.921 | 265.282 | 37 | 1504/0 | 1169/983 |
| r2-jolt | 2 | 3216→6216 | 119.630 | 25.077 | 14.176 | 2.363 | 4.725 | 281.540 | 33 | 1499/5 | 1173/976 |
| r2-jolt | 3 | 6216→9216 | 125.071 | 23.986 | 14.176 | 2.363 | 4.725 | 285.034 | 18 | 1351/153 | 1011/888 |
| r2-jolt | 4 | 9216→12216 | 121.701 | 24.651 | 13.114 | 2.186 | 4.371 | 285.309 | 13 | 1348/156 | 1013/853 |
| r2-jolt | 5 | 12216→15216 | 116.155 | 25.828 | 10.909 | 1.818 | 3.636 | 276.917 | 4 | 1348/156 | 1012/859 |
| r2-jolt | 6 | 15216→18216 | 120.732 | 24.848 | 10.913 | 1.819 | 3.638 | 274.902 | 3 | 1348/156 | 1015/845 |
| r2-stock | 1 | 219→3219 | 149.458 | 20.073 | 42.902 | 7.150 | 14.301 | 295.280 | 30 | 1504/0 | 1187/1111 |
| r2-stock | 2 | 3219→6219 | 143.782 | 20.865 | 39.232 | 6.539 | 13.077 | 295.349 | 18 | 1490/14 | 1163/1071 |
| r2-stock | 3 | 6219→9219 | 139.719 | 21.472 | 36.476 | 6.079 | 12.159 | 295.441 | 13 | 1350/154 | 1011/941 |
| r2-stock | 4 | 9219→12219 | 135.225 | 22.185 | 34.592 | 5.765 | 11.531 | 293.732 | 9 | 1349/155 | 1014/951 |
| r2-stock | 5 | 12219→15219 | 126.732 | 23.672 | 31.426 | 5.238 | 10.475 | 291.138 | 8 | 1349/155 | 1015/941 |
| r2-stock | 6 | 15219→18219 | 131.262 | 22.855 | 31.495 | 5.249 | 10.498 | 299.438 | 8 | 1348/156 | 1017/946 |

每窗 `server_tps` 与墙钟 TPS 最大差：r1-stock `0.007`、r1-jolt
`0.063`、r2-jolt `0.082`、r2-stock `0.044` TPS，方向一致。
Jolt 的通用 `world_manifolds` 字段全为 0，而 Stock 为 `2795-3459`；
这是不同后端的汇总字段口径，不能把 Jolt 的 0 当作无接触，也不拿它与
Stock 的原始流形数直接作工作量相等证明。

## 每轮全程与前后半程汇总

每半程 9000 ticks；墙钟 TPS 为 9000 除以该半程墙钟之和，物理 `ms/子步`
按该半程总 `step_us_total` 与实际子步总数计算。

| 轮-臂 | 范围 | 墙钟 s | 墙钟 TPS | step 总 s | ms/子步 | ms/tick | p99 逐窗范围 ms | 有目标投石机范围 |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| r1-stock | 全程 1-6 | 795.239 | 22.635 | 209.578 | 5.8216 | 11.643 | 292.358-300.659 | 5-23 |
| r1-stock | 前半 1-3 | 418.022 | 21.530 | 116.206 | 6.4559 | 12.912 | 294.464-300.659 | 10-23 |
| r1-stock | 后半 4-6 | 377.217 | 23.859 | 93.373 | 5.1874 | 10.375 | 292.358-298.645 | 5-8 |
| r1-jolt | 全程 1-6 | 733.893 | 24.527 | 78.879 | 2.1911 | 4.382 | 281.752-299.500 | 5-37 |
| r1-jolt | 前半 1-3 | 376.066 | 23.932 | 44.076 | 2.4486 | 4.897 | 281.752-292.908 | 15-37 |
| r1-jolt | 后半 4-6 | 357.827 | 25.152 | 34.803 | 1.9335 | 3.867 | 286.438-299.500 | 5-11 |
| r2-jolt | 全程 1-6 | 717.809 | 25.076 | 78.050 | 2.1680 | 4.336 | 265.282-285.309 | 3-37 |
| r2-jolt | 前半 1-3 | 359.221 | 25.054 | 43.113 | 2.3952 | 4.790 | 265.282-285.034 | 18-37 |
| r2-jolt | 后半 4-6 | 358.589 | 25.098 | 34.937 | 1.9408 | 3.882 | 274.902-285.309 | 3-13 |
| r2-stock | 全程 1-6 | 826.179 | 21.787 | 216.123 | 6.0034 | 12.007 | 291.138-299.438 | 8-30 |
| r2-stock | 前半 1-3 | 432.959 | 20.787 | 118.610 | 6.5895 | 13.179 | 295.280-295.441 | 13-30 |
| r2-stock | 后半 4-6 | 393.220 | 22.888 | 97.512 | 5.4173 | 10.835 | 291.138-299.438 | 8-9 |

物理子步边界：`r2-jolt` 窗 6 记录 `6001`，其余所有窗口均为 `6000`；
因此 r2 Jolt 全程子步合计为 `36001`，`soak_compare.py` 按该实际总数
加权。该 ±1 子步未使窗口失效，本次没有进一步定位其边界来源。

## 两轮 `soak_compare.py` 配对结果

两次比较的 `common_phases` 均为 `[1, 2, 3, 4, 5, 6]`，两轮脚本哈希、
输入身份、host 映射与连续边界校验全部通过。聚合结果：

| 轮 | 臂 | 墙钟 s | 墙钟 TPS | 子步 | ms/子步 |
|---|---|---:|---:|---:|---:|
| r1 | stock | 795.239 | 22.635 | 36000 | 5.8216 |
| r1 | jolt | 733.893 | 24.527 | 36000 | 2.1911 |
| r1 | Jolt - Stock | -61.347 s | +1.892（+8.36%） | 0 | -3.6305（-62.36%） |
| r2 | stock | 826.179 | 21.787 | 36000 | 6.0034 |
| r2 | jolt | 717.809 | 25.076 | 36001 | 2.1680 |
| r2 | Jolt - Stock | -108.370 s | +3.289（+15.10%） | +1 | -3.8354（-63.89%） |

逐窗 Jolt 相对 Stock：

- r1：墙钟每窗均较短，范围 `-18.00%` 至 `-4.17%`；TPS 均较高，
  `+4.36%` 至 `+21.96%`；物理 ms/子步均较低，`-63.67%` 至
  `-60.17%`。p99 在 5/6 窗较低（低 `0.67-18.91 ms`），仅窗 6 高
  `0.85 ms`。
- r2：墙钟每窗均较短，`-23.38%` 至 `-8.02%`；TPS 均较高，
  `+8.72%` 至 `+30.51%`；物理 ms/子步均较低，`-65.59%` 至
  `-61.14%`。p99 六窗全部较低，低 `8.42-30.00 ms`。
- 两轮合计 12 个配对窗中，Jolt 的墙钟、TPS 与物理 ms/子步均在全部
  12 窗方向上占优；p99 在 11/12 窗较低，配对差值范围为
  `-30.00 ms` 至 `+0.85 ms`。

前/后半程配对差异：

| 范围 | 轮 | Jolt / Stock 墙钟 TPS（差） | Jolt / Stock 墙钟 s（差） | Jolt / Stock ms/子步（差） | Jolt / Stock step 总 s（差） |
|---|---|---:|---:|---:|---:|
| 前半 1-3 | r1 | 23.932 / 21.530（+11.16%） | 376.066 / 418.022（-10.04%） | 2.4486 / 6.4559（-62.07%） | 44.076 / 116.206（-72.130） |
| 前半 1-3 | r2 | 25.054 / 20.787（+20.53%） | 359.221 / 432.959（-17.03%） | 2.3952 / 6.5895（-63.65%） | 43.113 / 118.610（-75.497） |
| 后半 4-6 | r1 | 25.152 / 23.859（+5.42%） | 357.827 / 377.217（-5.14%） | 1.9335 / 5.1874（-62.73%） | 34.803 / 93.373（-58.570） |
| 后半 4-6 | r2 | 25.098 / 22.888（+9.66%） | 358.589 / 393.220（-8.81%） | 1.9408 / 5.4173（-64.17%） | 34.937 / 97.512（-62.575） |

两轮中 Jolt 相对 Stock 的全程 TPS 优势为 `+8.36%` 至 `+15.10%`，
墙钟差为 `-7.71%` 至 `-13.12%`，物理 ms/子步差为 `-62.36%` 至
`-63.89%`。前半程的 TPS 优势范围较宽（`+11.16%` 至 `+20.53%`），
后半程较窄（`+5.42%` 至 `+9.66%`）；方向在四个半程配对中一致。

## 两轮汇总与差异范围

| 臂 | 轮 | 全程墙钟 s | 全程 TPS | 全程 ms/子步 | p99 逐窗范围 ms | 前半 TPS | 后半 TPS |
|---|---|---:|---:|---:|---:|---:|---:|
| stock | r1 | 795.239 | 22.635 | 5.8216 | 292.358-300.659 | 21.530 | 23.859 |
| stock | r2 | 826.179 | 21.787 | 6.0034 | 291.138-299.438 | 20.787 | 22.888 |
| jolt | r1 | 733.893 | 24.527 | 2.1911 | 281.752-299.500 | 23.932 | 25.152 |
| jolt | r2 | 717.809 | 25.076 | 2.1680 | 265.282-285.309 | 25.054 | 25.098 |

- Stock 自身两轮变化：全程墙钟 `795.239→826.179 s`（差 `30.940 s`），
  TPS `22.635→21.787`（差 `0.848`），ms/子步
  `5.8216→6.0034`（差 `0.1818`）；两轮 p99 总范围为
  `291.138-300.659 ms`。
- Jolt 自身两轮变化：全程墙钟 `733.893→717.809 s`（差 `16.084 s`），
  TPS `24.527→25.076`（差 `0.550`），ms/子步
  `2.1911→2.1680`（差 `0.0231`）；两轮 p99 总范围为
  `265.282-299.500 ms`。
- 同臂轮间 TPS 差：Stock `0.848`，Jolt `0.550`；该变异与两轮 Jolt
  相对 Stock 的配对差值范围（TPS `+8.36%` 至 `+15.10%`）一起说明
  两轮点估计并不稳定。ABBA 顺序减少了单调臂序偏置，但每个臂仍只有
  两次独立进程样本，不能从小样本给出置信区间。

## 逻辑 tick 与 WallUpdate

按两轮各臂合计 36000 ticks 除以测量总墙钟，Stock 为 22.203 TPS，
Jolt 为 24.798 TPS（+11.69%）。按 `stress_scenes.py` 的 `MEASURE_START`，
`wall_n` 统计 WallUpdate 间隔，`tick_n` 统计世界周期任务回调间隔。
以下计数来自各局 `summary.json` 的 `windows[].metrics`，加总六窗；
`tick_p99_ms` 单独列逐窗范围，不是全程分位数。

| 臂 | wall_n | tick_n | tick 间隔 >=100 ms | tick_p99_ms 范围 |
|---|---:|---:|---:|---:|
| r1-stock | 18178 | 17991 | 365 | 293.640-300.537 |
| r1-jolt | 19938 | 17990 | 390 | 288.269-300.903 |
| r2-stock | 18079 | 17992 | 386 | 289.307-299.072 |
| r2-jolt | 20169 | 17991 | 349 | 274.984-287.048 |

逻辑 tick 回调间隔 p99 也有 11/12 窗更低，配对差 -21.545 至 +2.441 ms。
但 >=100 ms 的间隔次数一轮增加、一轮减少。相同 tick 数下 Jolt 记录到
更多 WallUpdate 间隔，不能把物理节省与整局节省的差额全归给 Lua 逻辑。

## 原始实体失效、资源与退出

`validated_windows=false` 只来自最初始 1504 实体中的 butterfly 离场；
其余 14 类受追踪 prefab 每窗缺失均为 0：

| 轮-臂 | 窗1 | 窗2 | 窗3 | 窗4 | 窗5 | 窗6 |
|---|---:|---:|---:|---:|---:|---:|
| r1-stock butterfly 缺失 | 0 | 7 | 154 | 154 | 155 | 155 |
| r1-jolt butterfly 缺失 | 0 | 5 | 155 | 155 | 155 | 156 |
| r2-jolt butterfly 缺失 | 0 | 5 | 153 | 156 | 156 | 156 |
| r2-stock butterfly 缺失 | 0 | 14 | 154 | 155 | 155 | 156 |

四局都进入过 day/dusk/day 场景阶段，未出现死亡、重置或物理/Lua 错误。
上述原始实体失效按已知生命周期现象单列，不阻塞六窗有效测量。

四局均在测后等待中未自行退出，全部为 `game-quit-timeout`、
`controller_sent_signal=SIGKILL`、`process_exit_code=-9`。驱动进程总墙钟
`total_wall_s`：r1-stock `852.699 s`、r1-jolt `790.888 s`、
r2-jolt `774.451 s`、r2-stock `884.516 s`；对应测量窗
`elapsed_window_s` 为 `795.241/733.893/717.810/826.180 s`。驱动总时长
包含启动、预热和测后等待，不能替代六窗测量墙钟。

测量窗内采样 RSS 范围与线程数：

| 轮-臂 | RSS MiB | 每窗采样线程数 |
|---|---|---:|
| r1-stock | 923.6-1455.1 | 74-79 |
| r1-jolt | 787.8-1222.2 | 80-84 |
| r2-jolt | 758.4-1481.7 | 80-84 |
| r2-stock | 952.6-1296.8 | 76-79 |

这些是单轮观测，不作为泄漏或长期趋势结论。

## 原始产物哈希

| 路径 | SHA-256 |
|---|---|
| `builds/awake-clean-stock-r1-20261219-a/game.log` | `5db97cc88b2f7da117a102adc2ff04e31f39b3ee94216a5a08d8aa062ae2fc54` |
| `builds/awake-clean-stock-r1-20261219-a/summary.json` | `91a966133d6143ad9d24535209d466b5c17220ba7b0f53078832300912c6532a` |
| `builds/awake-clean-stock-r1-20261219-a/samples.jsonl` | `ab52fec04d5cee6a40b912c97c622e5c14840ee644a69ff9b6c564ebfb100e2b` |
| `builds/awake-clean-stock-r1-20261219-a/mapped-text-files.txt` | `8ebe274fd3be1f72e9f45b69a720f997ee80005e6f2d43fbaa1b85ec3e39b100` |
| `builds/awake-clean-jolt-r1-20261219-a/game.log` | `7ee715645d8c0ddf487a6cc472db52229c5b24e97d29b5366b7f5cfa1190d497` |
| `builds/awake-clean-jolt-r1-20261219-a/summary.json` | `59e4ef6c4696ed1d9786388e5dc55c4b31050b17bc7ee335e7c629310b8520a6` |
| `builds/awake-clean-jolt-r1-20261219-a/samples.jsonl` | `3c23590a5760f80754828b69402260d52587f4064adb2984f6a7e35b7566deda` |
| `builds/awake-clean-jolt-r1-20261219-a/mapped-text-files.txt` | `93353730b7eb5d0d659af16fb09648816bf79b2df0c36b6d4399069a66913b7c` |
| `builds/awake-clean-jolt-r1-20261219-a/soak-compare.json` | `0a1ac69905ad133c8fb83f594b394dada7dfd1c7dab3c28ad997023f3a9ee681` |
| `builds/awake-clean-jolt-r2-20261219-a/game.log` | `4be2edeeda490b131f511dbc0f084437ad0bf881998ca0ac69ab2a234eff41c2` |
| `builds/awake-clean-jolt-r2-20261219-a/summary.json` | `db5f1dc123344b963eee00f334b242ef7d7b81f132df333c8fbc83263324b06b` |
| `builds/awake-clean-jolt-r2-20261219-a/samples.jsonl` | `417394adb93e513a49fd50089de8611969f549b2cbc2572beb57ad0823d4c0c0` |
| `builds/awake-clean-jolt-r2-20261219-a/mapped-text-files.txt` | `d0513e398cb8dc9dc43aee39b7c3730498c044de9284fbcfab23854e8c26647a` |
| `builds/awake-clean-jolt-r2-20261219-a/soak-compare.json` | `e79013eec91db8e452ac243e368fb445315ce38c374354f39bedde9f11e4b9b3` |
| `builds/awake-clean-stock-r2-20261219-a/game.log` | `9748b125184f6c33f50c0165055df0ed2a6841aafa8b5ffd8788785d49dd5f1e` |
| `builds/awake-clean-stock-r2-20261219-a/summary.json` | `1918d0e43ed490947828671f7142752f96ae298ac5cd1b64ee6d3372a01c5430` |
| `builds/awake-clean-stock-r2-20261219-a/samples.jsonl` | `f0c7b5c1aa6eddd67954a703eccd47bcb9162677dd78da8720b12bb2519cbccc` |
| `builds/awake-clean-stock-r2-20261219-a/mapped-text-files.txt` | `1d709c7e06a215d4fc824875a5fb3b1bd2680f9b65978c58cbdebab47fdd359d` |

## 实际工作量限制与解释边界

- **没有 lifecycle 探针**：这轮只记录 `JAWAKE_ROCK` 首次 GUID，没有
  `JLIFE` 行，无法从原始证据给出每窗发射数、命中/取消数、在途弹丸、
  `NumEnts`、老弹丸睡眠或高度，也不能确认两臂实际发射量完全相同。
  因此不把本报告的 TPS/物理差异直接归因为某一颗弹丸或某个唤醒事件。
- **目标与刚体工作集有差异**：`catapults_with_target` 逐窗
  r1 Stock `23/14/10/8/6/5`、Jolt `37/27/15/11/7/5`；r2 Stock
  `30/18/13/9/8/8`、Jolt `37/33/18/13/4/3`。Jolt 在前两窗目标更多，
  r2 后段目标更少，说明投石机活跃战斗工作集不同。
  动态刚体范围 Stock `1008-1187`、Jolt `1011-1202` 接近，但活动刚体
  Stock `941-1111`、Jolt `819-1030`，休眠刚体 Stock `61-93`、
  Jolt `123-200`；这些是后端的原生刚体状态报告，不是接触工作量等价的
  证明。
- **没有 CPU/阶段拆解**：未使用 frame 或 work-clock，墙钟 TPS 与 p99
  包含游戏全部逻辑/物理/GC/系统调度；回调间隔不能
  直接称为 CPU 开销。WallUpdate 高 p99（约 265-301 ms）与均值相差大，
  说明存在尾部停顿，不能从本实验判断其来源。
- **两轮样本有限**：ABBA 顺序抵消了部分臂序影响，但每个臂只有两个独立
  进程，且同一臂轮间 TPS 差达 Stock `0.848`、Jolt `0.550`；不给出正式
  置信区间、不宣称长期稳定或 Android 真机性能。Stock 是本地重编夹具，
  不是 APK 原版；四局测后 `-9` 也不是正常退出。
- **可复核结论仅限本批次**：在四局全部有效、顺序 ABBA、无 life/frame/
  work/flight 探针且磁盘门禁均通过的前提下，Jolt 两轮全程 TPS 为
  `24.527/25.076`，Stock 为 `22.635/21.787`；两轮配对方向一致，原生物理
  ms/子步 Jolt 约低 62%-64%，但实际工作集、尾部停顿与样本规模限制仍
  需要更大规模正式实验才能外推。
