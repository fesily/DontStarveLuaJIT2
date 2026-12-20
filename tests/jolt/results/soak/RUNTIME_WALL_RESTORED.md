# 恢复模板后的无物理探针外部墙钟验收（RUNTIME_WALL_RESTORED）

2026-12-20，在 macOS 托管 Android DST 2.3.1 的同一 1504 原点场景与
`fixture-v2/world` 快照上，按 `dst-performance` 技能执行。三组各两轮、
顺序为 C1、B1、A1、A2、B2、C2，每局 18000 ticks（六窗各 3000 ticks），
单进程、单世界、预热 180 ticks。以下 A = stock、B = jolt、
C = optimized；增幅均按 `candidate TPS / baseline TPS - 1` 计算。

**旧 `builds/jolt-runtime-wall-20261219-C1` 与旧 `RUNTIME_WALL.md`
保持原样，不进入本报告任何计算。** 恢复批次使用恢复后的独立模板
`builds/jolt-wall-template-v1/android`；六个目录均为
`builds/jolt-runtime-wall-restored-v1-*`，与旧批次完全分离。

## 恢复说明与隔离

旧尝试首先因 `df -h builds` 只有 3.6 GiB 在 B1 前停止；清理后恢复时又因
缺失旧 Android 根目录
`~/Library/Application Support/MacApk/com.playdigious.dst`
而在创建输出目录前失败。旧 `RUNTIME_WALL.md` 仅保留在本地。

本次工作区模板从运行缓存与部分配置重建，排除了旧集群/世界索引；
`soak.py --android-root` 将 `builds/jolt-wall-template-v1/android` 复制到
每个新运行目录。恢复短测 `builds/jolt-wall-recovery-pilot-v1` 已通过，
其 summary SHA-256 为
`ae1b9c9062875be4449e35478afa2e591611434ef252f6dd84294f961f8640c9`；
短测只作为模板可用性证据，不计入下述六局统计。

六局 summary 的 `android_root` 均指向仓库下的：

`builds/jolt-wall-template-v1/android`

## 磁盘门禁、独占与复现命令

每局前执行 `df -h builds` 与 `pgrep -x macapk-runtime`：

| 检查时点 | 可用空间 | 游戏进程 | 动作 |
|---|---:|---|---|
| C1 前 | 17 GiB | 无 | 启动 |
| B1 前 | 17 GiB | 无 | 启动 |
| A1 前 | 17 GiB | 无 | 启动 |
| A2 前 | 17 GiB | 无 | 启动 |
| B2 前 | 17 GiB | 无 | 启动 |
| C2 前 | 16 GiB | 无 | 启动 |

六局结束后 `df -h builds` 可用 16 GiB。全程独占串行，未清理旧输出，
未结束任何非本任务进程，未重试。

每局公共参数为 `--android-root builds/jolt-wall-template-v1/android
--external-wall --measurement-only --protect-player --awake-rocks
--ticks 18000 --span 3000 --timeout 1800`，`ORCA_BACKGROUND_LAUNCH=1`、
`python3.12 -B`，不传 `--no-wake`，由驱动默认启动 `caffeinate -diu`。
三组臂参数及新目录如下：

```sh
# C1
env ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/jolt-runtime-wall-restored-v1-C1 \
  --android-root builds/jolt-wall-template-v1/android --external-wall \
  --measurement-only --protect-player --awake-rocks \
  --ticks 18000 --span 3000 --timeout 1800 \
  --arm jolt --module builds/jolt-runtime-opt-v1/libbullet282_stock.so \
  --host builds/jolt-c100-v1/libdj_backend.dylib

# B1
env ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/jolt-runtime-wall-restored-v1-B1 \
  --android-root builds/jolt-wall-template-v1/android --external-wall \
  --measurement-only --protect-player --awake-rocks \
  --ticks 18000 --span 3000 --timeout 1800 \
  --arm jolt \
  --module builds/jolt-runtime-independent-check-v2/libbullet282_stock.so \
  --host builds/jolt-c100-v1/libdj_backend.dylib

# A1
env ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/jolt-runtime-wall-restored-v1-A1 \
  --android-root builds/jolt-wall-template-v1/android --external-wall \
  --measurement-only --protect-player --awake-rocks \
  --ticks 18000 --span 3000 --timeout 1800 \
  --arm stock --module builds/jolt-stock-runtime-v1/libbullet282_stock.so

# A2
env ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/jolt-runtime-wall-restored-v1-A2 \
  --android-root builds/jolt-wall-template-v1/android --external-wall \
  --measurement-only --protect-player --awake-rocks \
  --ticks 18000 --span 3000 --timeout 1800 \
  --arm stock --module builds/jolt-stock-runtime-v1/libbullet282_stock.so

# B2
env ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/jolt-runtime-wall-restored-v1-B2 \
  --android-root builds/jolt-wall-template-v1/android --external-wall \
  --measurement-only --protect-player --awake-rocks \
  --ticks 18000 --span 3000 --timeout 1800 \
  --arm jolt \
  --module builds/jolt-runtime-independent-check-v2/libbullet282_stock.so \
  --host builds/jolt-c100-v1/libdj_backend.dylib

# C2
env ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/jolt-runtime-wall-restored-v1-C2 \
  --android-root builds/jolt-wall-template-v1/android --external-wall \
  --measurement-only --protect-player --awake-rocks \
  --ticks 18000 --span 3000 --timeout 1800 \
  --arm jolt --module builds/jolt-runtime-opt-v1/libbullet282_stock.so \
  --host builds/jolt-c100-v1/libdj_backend.dylib
```

## 输入与测量口径

| 输入或工具 | SHA-256 |
|---|---|
| C `builds/jolt-runtime-opt-v1/libbullet282_stock.so` | `de9902cfb3f585faec7a7d7d4cd493e4e64e6e110ecde5c8f1ebff37a09b3928` |
| B `builds/jolt-runtime-independent-check-v2/libbullet282_stock.so` | `512741efb959c4bd98ad9d5b0c51a1f4dcc4d3026288a148fd09203fcc089d83` |
| A `builds/jolt-stock-runtime-v1/libbullet282_stock.so` | `31fd30355081552df32c4bb10d3c238f0ed30e8216cdb9256e3031e431620fd2` |
| `builds/jolt-c100-v1/libdj_backend.dylib` | `d126f23e334d07851487c07166d4089b50a86542b0d54ebf422422bc0e458fa1` |
| `builds/fixture-v2/world` | `ae1bbb29f98477b9591efef2755ae344a73341a795ece2cedd449a1f684070e5` |
| `macapk-runtime` | `13c44561c4c1f1c90f92f8f155113774535bc736fd8b554cdc44b1b93ae30ff5` |
| DST 2.3.1 APK | `ef07f3211f74145e291475717b5b80e56750b99aca0a53d9e047a8fbc7751aa0` |
| APK 内 `libDontStarve.so` | `72d5ef2ef13b5db14041f897858762f9d7e4d1c89c144e94fd370c3a3f71f478` |
| `tests/jolt/tools/soak.py`（也是六局 `driver_sha256`） | `514e17917d662426ea64a4137d74ec9d62705abbc11a71093609c2108be9ae54` |
| `tests/jolt/tools/soak.lua` | `b42543d59cae9db1640f9c518b151f49553cbb6a71d82e22e26545ca34d87acb` |
| `tests/jolt/tools/awake_rocks.lua` | `f0b1be1ce20fe70427c06b483e1c292e9f624f757bc9072b554344cd5abf7c51` |
| 六局共同 `soak_script_sha256` | `4612aab3fd4a05253c3102e5e740ff66f0f431aa61d6e60eb22589926e46022f` |

- `--external-wall` 要求模块不含 `DST_BULLET_MEASURE`、`JRUNTIME`、
  `JQUERY` 等探针标记。staged Lua 移除了 `DST_BULLET_MEASURE` 与内置
  MEASURE_START/STOP，只保留外层 tick 标记与检查，因此本报告没有
  `physics`、`metrics`、`JCTX`、life/frame/work 数据。
- `Observer` 每 0.15 s（150 ms）轮询日志；`BEGIN`/`END` 由 Python
  `time.monotonic()` 在观察到日志行时记录，包含日志生成/交付延迟并受
  150 ms 轮询量化影响。
- `elapsed_window_s` 是第一窗 `BEGIN` 到第六窗 `END` 的外部观察间隔，
  包含窗间日志/控制间隙；`external_wall_tps = 18000 /
  elapsed_window_s`。每窗 `observed_wall_s` 与 `wall_tps` 是各窗
  `BEGIN` 到 `END` 的独立观察值，六窗之和略小于总 `elapsed_window_s`。
- 该口径是**端到端外部墙钟**，包含全部游戏逻辑、物理、GC、日志交付和
  系统调度，不是物理耗时或 CPU 时间。预热、启动、测后退出等待不计入
  `elapsed_window_s`，但 `total_wall_s` 包含它们。

## 逐局验收与汇总

| 局 | PID | awake_rock_guid | 模块/宿主映射 | 测量窗秒 s | 驱动总墙钟 s | external_wall_tps | 结果 |
|---|---:|---:|---|---:|---:|---:|---|
| C1 | 46692 | 129488 | opt 模块 + C100 宿主 | 680.357168 | 733.966705 | 26.456692 | 有效 |
| B1 | 51289 | 129318 | independent-check 模块 + C100 宿主 | 668.147988 | 723.336715 | 26.940139 | 有效 |
| A1 | 51672 | 129493 | stock runtime 模块，无宿主 | 736.484405 | 792.434271 | 24.440436 | 有效 |
| A2 | 53002 | 129447 | stock runtime 模块，无宿主 | 749.290750 | 805.075213 | 24.022717 | 有效 |
| B2 | 54177 | 129370 | independent-check 模块 + C100 宿主 | 687.640807 | 743.136166 | 26.176457 | 有效 |
| C2 | 56428 | 129551 | opt 模块 + C100 宿主 | 667.420948 | 722.861834 | 26.969486 | 有效 |

六局逐一的公共验证均通过：

- `validated_measurement=true`、`inputs_unchanged=true`、`lsof_exit_code=0`、
  `anomalies=[]`、`bounds_diagnostics=[]`；`external_wall=true`、
  `observer_poll_s=0.15`、`awake_rocks=true`、`life_probe=false`、
  `frame_probe=false`。
- `android_root` 均为恢复模板的绝对路径；快照哈希均为 `ae1bbb29...`；
  `driver_sha256` 均为 `514e1791...`；`soak_script_sha256` 均为
  `4612aab3...`；APK、runtime 与 APK 内 `libDontStarve.so` 哈希六局一致。
- B/C 四局 `host_mapped=true`，text 映射同时含对应 B 或 C 模块与
  `jolt-c100-v1/libdj_backend.dylib`；A 两局 `host_mapped=false`，映射
  只含 `jolt-stock-runtime-v1/libbullet282_stock.so`。各局 summary
  `module_sha256`、`host_sha256` 与输入表一致。
- 六局均有预热前 `JAWAKE_ROCK <GUID>` 与 summary 的 `awake_rock_guid`
  一致、`SOAK_INVINCIBLE true`、`SOAK_WARMUP 180`、VM 自报
  `Lua 5.1 / function / table / LuaJIT 2.1.ROLLING / false`。
- 六局日志无 `J*_ERROR`、`LUA ERROR`、`SCRIPT ERROR`、bounds、脚本
  traceback，且无 `DST_BULLET_MEASURE`、`JCTX`、`JLIFE`、`JFRAME`、
  `JWORK` 探针行。每局均出现 `SOAK_COMPLETE 18000`、
  `SOAK_QUIT function`、`c_shutdown false`、`Ending the sim now!`。
- 原始 `validated_windows=false` 均保留；唯一缺失类别是正常离场的原始
  butterfly，其余 14 类 prefab 每窗缺失均为 0。
- 六局全部为 `shutdown=game-quit-timeout`、
  `controller_sent_signal=SIGKILL`、`process_exit_code=-9`、
  `normal_process_exit=false`，驱动 CLI 返回 1。这是任务明示的已知
  测后超时，不阻断有效测量；未重试。

### 逐窗 wall TPS

| 局 | 窗1 | 窗2 | 窗3 | 窗4 | 窗5 | 窗6 | 逐窗范围 |
|---|---:|---:|---:|---:|---:|---:|---:|
| C1 | 27.146 | 26.713 | 26.743 | 27.331 | 26.594 | 24.433 | 24.433-27.331 |
| B1 | 27.109 | 26.882 | 26.605 | 26.596 | 27.238 | 27.226 | 26.596-27.238 |
| A1 | 22.144 | 23.011 | 24.596 | 25.430 | 26.535 | 25.503 | 22.144-26.535 |
| A2 | 22.027 | 22.880 | 23.758 | 24.546 | 26.197 | 25.217 | 22.027-26.197 |
| B2 | 26.887 | 25.377 | 25.591 | 24.710 | 27.430 | 27.313 | 24.710-27.430 |
| C2 | 27.097 | 26.890 | 26.649 | 26.665 | 27.287 | 27.245 | 26.649-27.287 |

### 逐窗 observed_wall_s

| 局 | 窗1 | 窗2 | 窗3 | 窗4 | 窗5 | 窗6 | 逐窗范围 |
|---|---:|---:|---:|---:|---:|---:|---:|
| C1 | 110.514 | 112.305 | 112.181 | 109.765 | 112.806 | 122.787 | 109.765-122.787 |
| B1 | 110.666 | 111.597 | 112.759 | 112.797 | 110.140 | 110.188 | 110.140-112.797 |
| A1 | 135.476 | 130.371 | 121.973 | 117.970 | 113.060 | 117.634 | 113.060-135.476 |
| A2 | 136.194 | 131.116 | 126.275 | 122.220 | 114.517 | 118.967 | 114.517-136.194 |
| B2 | 111.576 | 118.218 | 117.229 | 121.409 | 109.371 | 109.836 | 109.371-121.409 |
| C2 | 110.713 | 111.567 | 112.575 | 112.508 | 109.943 | 110.113 | 109.943-112.575 |

### 每窗缺失

| 局 | 窗1 | 窗2 | 窗3 | 窗4 | 窗5 | 窗6 |
|---|---:|---:|---:|---:|---:|---:|
| C1 | 0 | 10 butterfly | 155 butterfly | 156 butterfly | 156 butterfly | 156 butterfly |
| B1 | 0 | 10 butterfly | 156 butterfly | 156 butterfly | 156 butterfly | 156 butterfly |
| A1 | 0 | 8 butterfly | 154 butterfly | 155 butterfly | 155 butterfly | 155 butterfly |
| A2 | 0 | 9 butterfly | 155 butterfly | 155 butterfly | 156 butterfly | 156 butterfly |
| B2 | 0 | 11 butterfly | 154 butterfly | 155 butterfly | 155 butterfly | 155 butterfly |
| C2 | 0 | 16 butterfly | 156 butterfly | 156 butterfly | 156 butterfly | 156 butterfly |

## 各臂两轮总计

`臂总墙钟` 为两局 `elapsed_window_s` 之和；`总 ticks / 臂总墙钟` 即该臂
两轮合并 `external_wall_tps`。`逐窗墙钟和` 仅用于校验，小于总观察间隔
约 0.0004-0.0009 s。

| 臂 | r1 elapsed s / TPS | r2 elapsed s / TPS | 总 ticks | 两轮总墙钟 s | 逐窗墙钟和 s | 合并 external_wall_tps | 两轮驱动总墙钟 s |
|---|---|---|---:|---:|---:|---:|---:|
| A stock | 736.484405 / 24.440436 | 749.290750 / 24.022717 | 36000 | 1485.775154 | 1485.774109 | 24.229777 | 1597.509484 |
| B jolt | 668.147988 / 26.940139 | 687.640807 / 26.176457 | 36000 | 1355.788795 | 1355.787588 | 26.552808 | 1466.472881 |
| C optimized | 680.357168 / 26.456692 | 667.420948 / 26.969486 | 36000 | 1347.778116 | 1347.777195 | 26.710628 | 1456.828538 |

同臂两轮 `external_wall_tps` 极差：A `0.417719`、B `0.763683`、
C `0.512794` TPS。两轮为不同进程且只有两次样本，不提供置信区间。

## 每轮及两轮合并的 TPS 增幅

增幅定义：`(candidate TPS / baseline TPS - 1) * 100`；墙钟差为
candidate 减 baseline，负值表示 candidate 用时更短。

| 范围 | 比较 | Candidate TPS | Baseline TPS | TPS 增幅 | 墙钟差 s（百分比） |
|---|---|---:|---:|---:|---:|
| r1 | C/B | 26.456692 | 26.940139 | -1.795% | +12.209（+1.827%） |
| r1 | B/A | 26.940139 | 24.440436 | +10.228% | -68.336（-9.279%） |
| r1 | C/A | 26.456692 | 24.440436 | +8.250% | -56.127（-7.621%） |
| r2 | C/B | 26.969486 | 26.176457 | +3.030% | -20.220（-2.940%） |
| r2 | B/A | 26.176457 | 24.022717 | +8.965% | -61.650（-8.228%） |
| r2 | C/A | 26.969486 | 24.022717 | +12.267% | -81.870（-10.926%） |
| **两轮合并** | **C/B** | **26.710628** | **26.552808** | **+0.594%** | **-8.011（-0.591%）** |
| **两轮合并** | **B/A** | **26.552808** | **24.229777** | **+9.588%** | **-129.986（-8.749%）** |
| **两轮合并** | **C/A** | **26.710628** | **24.229777** | **+10.239%** | **-137.997（-9.288%）** |

解释要点：

- **B/A 与 C/A**：两轮均为明显正 TPS 增幅。B/A 为 `+10.228%` 与
  `+8.965%`，C/A 为 `+8.250%` 与 `+12.267%`；对应墙钟均缩短
  `7.6%-10.9%`。两轮合并分别为 `+9.588%` 与 `+10.239%`。
- **C/B**：两轮方向不一致，r1 为 `-1.795%`，r2 为 `+3.030%`；叠加后
  只有 `+0.594%`。不能从两轮得到稳定的 optimized 相对 jolt 外部墙钟
  优势，也不能把单个 r2 正结果当作确定收益。
- 窗口内波动也明显：C1 窗 6 的 TPS 24.433 低于前五窗；B2 窗 4 为
  24.710、窗 5-6 回升至 27.313-27.430；Stock 两轮前两窗均最慢。
  外部墙钟只说明这些整帧波动，不能定位其内部原因。

## 轮询、样本与解释局限

- **150 ms 日志轮询**：`Observer` 每 0.15 s 才读取一次新增日志并以观察到
  该行的 `time.monotonic()` 打戳。每窗 `observed_wall_s` 和总
  `elapsed_window_s` 含最多一个轮询量级的边界不确定性及日志交付延迟；
  不适合量化毫秒级或更细的内部阶段差异。
- **仅端到端墙钟**：该口径没有物理、Lua、线程 CPU 或 p99 指标，无法分离
  physics、logic、GC、日志或系统调度；不能把 TPS 增量归因于某个引擎
  子阶段。若要比较物理耗时，应使用既有带物理探针的独立诊断口径。
- **样本有限**：每组仅两局、共两个执行位置；B 的轮间 TPS 极差
  `0.764`，C/B 的轮间符号反转说明点估计不稳定。没有更多重复，不能给出
  正式置信区间或长期稳定性结论。
- **工作集未完全固定**：没有 life probe，不能统计发射/命中或全量动态
  实体；外部墙钟只约束同快照、同预热量、同 awake hook 和同六窗边界。
  B、C 使用不同的受测模块并共享 C100 宿主，A 为本地重编 Stock 夹具，
  不是 APK 自带 Bullet 原版；不能将差值声称为纯某个算法或 Android 真机
  性能。
- **恢复模板**：模板重建排除了旧集群/世界索引；本次所有六局均使用同一
  恢复模板，旧 C1 不属于此批，不能跨模板拼接。尽管 `fixture-v2/world`
  快照哈希仍为 `ae1bbb29...`，模板其他文件差异仍可能影响运行表现。
- 六局均为已知测后超时 `SIGKILL(-9)`，不是正常退出；这只限制退出质量，
  不影响已验证的 18000-tick 墙钟边界。

## 原始产物哈希

| 路径 | SHA-256 |
|---|---|
| `builds/jolt-runtime-wall-restored-v1-C1/game.log` | `91d81931705a6ec2be6b20370958fee573e258b4f184195967f7a16689141545` |
| `builds/jolt-runtime-wall-restored-v1-C1/summary.json` | `d7e2e98e835cefb095344970028278465076ba4f4e612f57a015c639cb8477d1` |
| `builds/jolt-runtime-wall-restored-v1-C1/samples.jsonl` | `d58344b69875494dd4f273d485a93772a9aaba2bd97aff78d5c05b95435db856` |
| `builds/jolt-runtime-wall-restored-v1-C1/mapped-text-files.txt` | `4115969c9adb8bd4a1560d1c29bc25099609134dd69c1674b3c51e03fba03819` |
| `builds/jolt-runtime-wall-restored-v1-B1/game.log` | `b7457624e306b961acfe6cabd2ff44f6e0e9219c7125e860866229a0664d0e01` |
| `builds/jolt-runtime-wall-restored-v1-B1/summary.json` | `d623b9e722ddc9787df12fd8310b13cb9d26c4b442a6396cac7bf22bde3bb082` |
| `builds/jolt-runtime-wall-restored-v1-B1/samples.jsonl` | `2782336656b0e827f6ac71417eace4c158b32b6890c23df0175af6a645160563` |
| `builds/jolt-runtime-wall-restored-v1-B1/mapped-text-files.txt` | `767d9432e246df87f6e114c05bb35f06aea2db06ffc18d39f7fa653a5705fc2b` |
| `builds/jolt-runtime-wall-restored-v1-A1/game.log` | `e739d0eefd0dae9573061b70b8485d6c2b88285e0045dc0b89b6a245b5d52f7c` |
| `builds/jolt-runtime-wall-restored-v1-A1/summary.json` | `954408cc1861504dba9830e9964bc72f6ad69f90d458fd6926eb88b48a2c72ac` |
| `builds/jolt-runtime-wall-restored-v1-A1/samples.jsonl` | `7fb0591e3a9ae38fb9487e4b0f961a41478aefd06a585b29cba305d44531d5b4` |
| `builds/jolt-runtime-wall-restored-v1-A1/mapped-text-files.txt` | `980a7d27c33f356c31bd48e007b8eb1d9e8a2d947e55f453ca7b91116cd6e5a4` |
| `builds/jolt-runtime-wall-restored-v1-A2/game.log` | `60e4e4088e54be5343d18c47b564946964c71c9c28c89dd00492ae6f83919fcc` |
| `builds/jolt-runtime-wall-restored-v1-A2/summary.json` | `03755c83d247468a96a7a21aeedf3b30616c729a1121fcf6c3da88c9e7333e4f` |
| `builds/jolt-runtime-wall-restored-v1-A2/samples.jsonl` | `d21555ef95e4f2277b1073081f3817430e3ec9f63bdd1799f4d0cf150ab59624` |
| `builds/jolt-runtime-wall-restored-v1-A2/mapped-text-files.txt` | `4c37ec50be4c46d0d82d62d356f95f2c4139ba1be40aeaa8fb663c9a170d2339` |
| `builds/jolt-runtime-wall-restored-v1-B2/game.log` | `e3504aee3722d8f93ab11f35530b01f90589de5501b6e666f0e2ee8f31f7c889` |
| `builds/jolt-runtime-wall-restored-v1-B2/summary.json` | `47c8d15860d0c75d77a1e490129ce5c34820d3609d6120540a435e400fa332a4` |
| `builds/jolt-runtime-wall-restored-v1-B2/samples.jsonl` | `85dfef73429e908b64b25a42fe2ecb74b6aafaf335d17afc299a37d31111ce9a` |
| `builds/jolt-runtime-wall-restored-v1-B2/mapped-text-files.txt` | `d215d2a0d0f6c45990ab8dd04ca46a892b7a340933c27538a33d3716c00aef54` |
| `builds/jolt-runtime-wall-restored-v1-C2/game.log` | `760be6681967625c1b13f165645ea8f48b82767e8898c25da0e3dae142a669d7` |
| `builds/jolt-runtime-wall-restored-v1-C2/summary.json` | `1128f1fabe6b76d906ba0ee3eda03e8fbd5a8944cd937f6c4cbe0fce29e408c9` |
| `builds/jolt-runtime-wall-restored-v1-C2/samples.jsonl` | `2c5ead90795fb247cfb26dc16ed8e53fca95df69c41d652f1c103e5ac0806570` |
| `builds/jolt-runtime-wall-restored-v1-C2/mapped-text-files.txt` | `619342f7ccc72bf24cc23887f606729ff70889fc1361b4869e7c1126bdb61e81` |
