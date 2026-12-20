# C100 非诊断 Jolt 与未接管 Bullet 1504 长测

2026-12-19，独占 macOS 26.7.1（25G241，Mac16,10，10 核）环境，串行完成
两局真实托管 Android DST 2.3.1 长测。第一局为非诊断 Release
`DJ_WARM_CLEAR100=ON` Jolt，第二局为未接管的本地重编 Bullet 2.82 对照。
未重编、未修改源码或旧产物、未使用 flight 录制；两局输出目录独立，
只在各自 APFS 克隆的 Android 根目录写入，未触碰用户存档。

**判定：Jolt C100 完成六窗 `validated_measurement=true`，无物理错误，
输入哈希未变；`validated_windows=false` 是因脚本保留了"全部 1504 原始实体
仍存活"的严格汇总谓词，而两臂均只发生原始 butterfly 失效。未接管 Bullet
也完成六窗、`validated_measurement=true`、`validated_windows=false`。
两局测后进程均在退出阶段超时，最终由夹具 `SIGKILL` 清理，未观察到正常退出。**

## 复现、构建与输入身份

实际执行顺序为 Jolt 后 Bullet。两局均使用 `ORCA_BACKGROUND_LAUNCH=1`，
驱动默认启动 `caffeinate -diu`，`--measurement-only`、`--protect-player`、
`--ticks 18000`、`--span 3000`、`--timeout 2400`，无 `DJ_FLIGHT_PREFIX`。
重跑必须换新输出目录，不复用现有证据。

```sh
env ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/c100-game-jolt-20261219-a \
  --module builds/jolt-c100-mod-v1/libbullet282_stock.so \
  --host builds/jolt-c100-v1/libdj_backend.dylib \
  --measurement-only --protect-player --ticks 18000 --span 3000 --timeout 2400

env ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/c100-game-stock-20261219-a \
  --arm stock \
  --module builds/jolt-soak-stock-mod-v2/libbullet282_stock.so \
  --measurement-only --protect-player --ticks 18000 --span 3000 --timeout 2400
```

两局输入与环境哈希相同，只有物理 guest（及 Jolt host）不同。Jolt 宿主
`CMakeCache.txt` 记录 `CMAKE_BUILD_TYPE=Release`、`DJ_FLIGHT=OFF`、
`DJ_WARM_CLEAR100=ON`；动态依赖只有系统 libc++/libSystem，无 zlib；
未导出 `dj_probe`/`dj_warm`/`dj_clear`/flight 诊断符号。Jolt 日志无
`JFLIGHT_OPEN`，符合非诊断路径。Bullet guest 为本地重编的
`jolt-soak-stock-mod-v2`，不是 APK 自带 Bullet；其本地修改上下文和补丁见
[BOUNDS_AB.md](BOUNDS_AB.md) 及 `builds/jolt-soak-stock-mod-v2/*.patch`。

| 输入 | SHA-256 |
|---|---|
| `builds/jolt-c100-v1/libdj_backend.dylib` | `d126f23e334d07851487c07166d4089b50a86542b0d54ebf422422bc0e458fa1` |
| `builds/jolt-c100-mod-v1/libbullet282_stock.so` | `86fd09d3618fb20615f63e2339778065bc08a3a085a0d645fafbd952502d9888` |
| `builds/jolt-soak-stock-mod-v2/libbullet282_stock.so` | `62d40ee2b6b7268559eb43fa20421ea5e66f0b426e883f6b7f681ef491363e8c` |
| `builds/fixture-v2/world`（session `D9A8E0CB75A7AFC8`） | `ae1bbb29f98477b9591efef2755ae344a73341a795ece2cedd449a1f684070e5` |
| `macapk-runtime` | `13c44561c4c1f1c90f92f8f155113774535bc736fd8b554cdc44b1b93ae30ff5` |
| DST 2.3.1 APK | `ef07f3211f74145e291475717b5b80e56750b99aca0a53d9e047a8fbc7751aa0` |
| APK 内 `libDontStarve.so` | `72d5ef2ef13b5db14041f897858762f9d7e4d1c89c144e94fd370c3a3f71f478` |
| 本次 fixture preload | `d1b5eef1d8a7f3e2014a75ac4d44dfdc9335b8986b33194dfca45f6d85a195ef` |

## 准入核验：进程、世界、VM、边界

- **Jolt**：PID `71401`，`--host` 显式路径嵌入 guest 并由驱动断言；
  `summary.json` 的 `host_mapped=true`、`lsof` 记录的 text 映射包含
  `builds/jolt-c100-v1/libdj_backend.dylib`。游戏日志仅加载指定
  `libbullet282_stock.so`，测量由同一虚拟世界 `JCTX 3` 从 epoch 1 创建、
  首次步进，到退出时 `JCTX 3 JDESTROY ... 18510 36458` 销毁。
- **Bullet**：PID `72801`；无 `--host`，`host_mapped=false`，text 映射
  只有指定 `jolt-soak-stock-mod-v2/libbullet282_stock.so`，无 Jolt dylib。
  guest 是未接管的本地重编 Bullet，不是 APK 自带实现。
- 两局均使用原装游戏 Lua（未部署仓库 LuaJIT）：预热日志均为
  `Lua 5.1`、`LuaJIT 2.1.ROLLING`、`jit.status()==false`。
- 两局均在生成/预热时打印 `SOAK_INVINCIBLE true`；全日志搜索未发现
  `Death Announcement` 或 `Received world reset request`。玩家保护生效，
  因而未接管 Bullet 也能跑完上一轮因死亡自动重置而未完成的第六窗。
- 两局均 1504 初始实体、固定快照与种子 123456、原点 `(0,0)`、180 模拟
  ticks 预热、六段各 3000 ticks。Jolt 正式 tick 为
  `227→3227→6227→9227→12227→15227→18227`；Bullet 为
  `215→3215→6215→9215→12215→15215→18215`，均连续无跳窗。
  Jolt `JCTX 3` 的六对 `JWORLD_WINDOW`/`JWINDOW_END` 边界在一次世界内闭合；
  原生总子步为 `5999+5×6000=35999`（第一窗是 5999，其余 6000，
  `validation_error=null`，未将其伪报为 6000）；Bullet 六窗均为 6000，共 36000。
  两局 `measurement_complete=true`、`validated_measurement=true`、
  `inputs_unchanged=true`，均无 `J*_ERROR`、`LUA ERROR`、`SCRIPT ERROR`、
  `JBOUNDS` 或 `bounds_diagnostics`。
- Jolt 真实物理活动：六窗累计 `JSLOTS created=26005, destroyed=24590,
  reused=24327, high-water=1678, alive=1415`，`JEVENTS` 记录并行/串行子步；
  每窗 `[bullet282-metrics] invalid=0`，sparse 过滤率 100%，通知增量 0
  （场景未安装 Lua 物理订阅，不等同于无物理碰撞）。Bullet 每窗均有
  manifold，末端分别为 `3453/3164/2837/2791/2718/2772`，`invalid=0`。

## 逐窗性能与差别

物理耗时取 `step_us_total / substeps`（外层 `stepSimulation` 总计，包含
同步/派发，不是纯求解器时间）；墙钟 TPS 为 `3000 / SOAK_BEGIN→SOAK_END` 的
墙钟秒数。**差异统一按 `(Jolt / Bullet - 1) × 100%`；物理为负表示 Jolt 更少，
TPS 为正表示 Jolt 更高。**

| 窗 / 累计 ticks | Jolt 物理 ms/子步 | Bullet 物理 ms/子步 | 物理差异 | Jolt 墙钟 TPS | Bullet 墙钟 TPS | TPS 差异 | Jolt 墙钟 s | Bullet 墙钟 s | 墙钟差异 |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 / 3000 | 2.602 | 7.087 | -63.29% | 23.377 | 19.394 | +20.54% | 128.331 | 154.684 | -17.04% |
| 2 / 6000 | 2.443 | 6.223 | -60.74% | 20.785 | 18.394 | +13.00% | 144.334 | 163.096 | -11.50% |
| 3 / 9000 | 1.906 | 5.388 | -64.62% | 19.749 | 18.562 | +6.39% | 151.908 | 161.618 | -6.01% |
| 4 / 12000 | 1.806 | 5.081 | -64.46% | 18.618 | 18.463 | +0.84% | 161.134 | 162.485 | -0.83% |
| 5 / 15000 | 1.561 | 4.527 | -65.52% | 19.054 | 19.568 | -2.62% | 157.446 | 153.314 | +2.70% |
| 6 / 18000 | 1.677 | 4.942 | -66.07% | 18.411 | 18.303 | +0.59% | 162.945 | 163.910 | -0.59% |
| **六窗总体** | **1.999** | **5.541** | **-63.92%** | **19.865** | **18.767** | **+5.85%** | **906.098** | **959.107** | **-5.53%** |

总体按原生实际子步加权：Jolt `71,965,770 µs / 35,999`，Bullet
`199,493,098 µs / 36,000`；物理时间约 2.772 倍加速（数值比值，不等同
总体运行时间比值）。总墙钟减少约 **53.01 秒**（-5.53%），墙钟 TPS 比
约 1.0585 倍。游戏探针 `server_tps` 与墙钟 TPS 基本一致（总体分别为
19.858 与 18.762）；墙钟 TPS 包含日志轮询边界，非高精度计时器。

## 逐窗存活与失效类别

存活为 1504 个原始场景实体的 `IsValid()`，不是世界中同名 prefab 当前数量。
两局每窗都核验 15 个初始 prefab；**所有失效均仅发生在原始 `butterfly`
（初始 156 个），其余 14 类（bee、berrybush、dragonflyfurnace、eyeturret、
flower、hound、killerbee、merm、pigman、rabbit、spider、spider_warrior、
winona_battery_high、winona_catapult）每窗失效数均为 0。**

| 边界 / 累计 ticks | Jolt 存活 | Jolt butterfly 失效 | Bullet 存活 | Bullet butterfly 失效 | Jolt 时段 | Bullet 时段 |
|---:|---:|---:|---:|---:|---|---|
| 3000 | 1504 | 0 | 1503 | 1 | day | day |
| 6000 | 1494 | 10 | 1491 | 13 | day | day |
| 9000 | 1349 | 155 | 1348 | 156 | dusk | dusk |
| 12000 | 1348 | 156 | 1348 | 156 | dusk | dusk |
| 15000 | 1348 | 156 | 1348 | 156 | day | day |
| 18000 | 1348 | 156 | 1348 | 156 | day | day |

原始失效数在黄昏进入后基本稳定，和 butterfly 离场行为一致；本轮只给了玩家
保护、没有再给原始场景实体无敌保护，不能把这种离场当成物理异常或当成
全体实体永久存活。`validated_windows=false` 即因该严格全活检查，不是窗口、
CRC、原生计数或输入校验失败。

## RSS、线程与退出

RSS/线程来自 `proc_pidinfo(PROC_PIDTASKINFO)`，每约 5 秒及窗口边界采样；
是包含 JVM、渲染、游戏 Lua、托管物理的整个进程读数，不是 Jolt 单独内存，
也不证明无泄漏。下表 RSS 为窗口起→末（该窗采样最小–最大），单位 MiB。

| 窗 | Jolt RSS MiB 起→末（范围）/线程 | Bullet RSS MiB 起→末（范围）/线程 |
|---:|---|---|
| 1 | 1332→1091 (1037–1332) / 80–82 | 1357→1102 (1037–1357) / 74–77 |
| 2 | 1091→1114 (1025–1135) / 81 | 1102→1093 (1045–1165) / 76 |
| 3 | 1114→1074 (1025–1128) / 80–81 | 1093→1034 (1034–1133) / 76 |
| 4 | 1074→1024 (1007–1115) / 80–81 | 1034→1098 (1019–1101) / 76–77 |
| 5 | 1024→1016 (966–1074) / 81 | 1098→1140 (1049–1144) / 76 |
| 6 | 1016→1086 (964–1086) / 80–81 | 1140→1086 (1025–1140) / 76 |
| 测量窗全部采样 | 964–1332 / 80–82 | 1019–1357 / 74–77 |

两局均由 `soak.py` 总墙钟记录（含克隆、启动、加载、预热、测量和退出）：
Jolt `963.015 s`，Bullet `1016.483 s`。测量窗实际耗时分别为
`906.098 s` 与 `959.107 s`。两局都发出 `c_shutdown(false)`，游戏日志
出现 `SOAK_QUIT function`、`c_shutdown false`、`Ending the sim now!` 和
`lua_close`；Jolt 还记录测量世界 `JCTX 3 JDESTROY`。但两者的
`shutdown=game-quit-timeout`、`normal_process_exit=false`、
`process_exit_code=-9`，均由控制器发送 `SIGKILL` 清理，**不能当作正常
进程退出**。两局自己的克隆根内未发现 dump/tombstone 文件。

## 原始证据与哈希

全部原始输出保留在各独立目录中，未覆盖旧结果：

| 路径 | SHA-256 |
|---|---|
| `builds/c100-game-jolt-20261219-a/game.log` | `12ce4703b04d3d488f221b1274bf278958acf167e1cb4a15f79d6f3d3245eb69` |
| `builds/c100-game-jolt-20261219-a/summary.json` | `5e668b19cee06b984ed8ed2fc07949f6e66254c5fd20eed703a189b42230a7fa` |
| `builds/c100-game-jolt-20261219-a/samples.jsonl` | `4ffde8479a231ee7e343f2af9f657b4684b0c3ed059a9e18eb4b86e82182b2c5` |
| `builds/c100-game-jolt-20261219-a/mapped-text-files.txt` | `74e97ba24530b0ee0d6f866bb3f1319811f0402d43887a556edaca175b694254` |
| `builds/c100-game-stock-20261219-a/game.log` | `f3dfa06db0389e20135a34079783e81e8fcb7495a6d7971b2a85757007170f5c` |
| `builds/c100-game-stock-20261219-a/summary.json` | `70f1a1cd9f4e8b1345d60934ca0252456c2c3a0ace866757a4e415fb90f9a225` |
| `builds/c100-game-stock-20261219-a/samples.jsonl` | `c01ca4c57967ae42017c6ab6cced0b7831dee5117b79cf9abb51494d0cf97d94` |
| `builds/c100-game-stock-20261219-a/mapped-text-files.txt` | `b903e7142c44d6c8f63c4fc0c498335b3c340ae8a29ced07e9364eec986025ce` |

## 局限

- 仅一次 Jolt→Bullet 顺序运行，不是反序配对、重复统计或随机化试验；
  文件缓存、系统负载和顺序影响无法量化，不能据此给出显著性、通用性能
  保证或 Android 真机性能结论。物理降幅与墙钟 TPS 同向，但第 5 窗 TPS
  反而略低，说明整机帧节奏和其他子系统不可由物理计时单独解释。
- 过程 CPU 权重上 Jolt `65.50 ms/tick` 对 Bullet `64.92 ms/tick` 略高
  （约 +0.89%）；物理耗时/墙钟 TPS 是不同边界，不能等同 CPU 节省。
  Jolt 线程数约 80–82、Bullet 约 74–77，系统调度/线程池因素未隔离。
- RSS 为整机进程采样，窗口首尾和采样点会波动；无 heap 归属、分配追踪、
  泄漏判定或长期驻留结论。未测 Jolt C100 对其他场景、不同随机轨迹、
  其他世界、真实 Android 或正常托管退出的覆盖。
- 测后 `SIGKILL` 是两局共同的退出限制；Jolt 的测量世界销毁证据来自
  `JDESTROY`，不等于进程自然退出。`measurement-only` 不覆盖测后对象
  churn 或重建。
