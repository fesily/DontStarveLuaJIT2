# DST 游戏接管实验索引

2026-12-20：[Jolt 5.7.0 速度越界、同输入回放与跨版本长测](JOLT_570.md)。该轮组别与下表不同。

运行入口见[保守版](RUNTIME_SMOKE.md)与[按世界冻结和合并的优化版](RUNTIME_OPTIMIZED.md)。[独立版六局外部墙钟对照](RUNTIME_WALL_RESTORED.md)使用拆分宿主计时宏之前的构建。下表是先前的诊断构建数据，不是独立运行版的性能。

截至 2026-12-19，推荐从 [TRIPLE_LONG](TRIPLE_LONG.md) 开始。它记录了实际游戏进程的命令、模块哈希、逐窗数据、异常值和退出状态。[REPORT](REPORT.md) 是早期记录，不是当前基线。

## 当前对照

macOS arm64 托管 Android DST 2.3.1，场景 1504，顺序 CBA / ABC。每组两局，每局预热 180 ticks 后测量 6 × 3000 ticks。TPS 按总 ticks / 总墙钟秒计算，物理耗时按实际子步加权。

| 组 | 模块与宿主 | TPS | ms/子步 | ms/tick（物理） |
| --- | --- | ---: | ---: | ---: |
| A | 本地重编 Bullet 2.82，非 APK 原版 | 21.665 | 5.9828 | 11.9656 |
| B | `--multi` + C100 | 24.579 | 2.2110 | 4.4221 |
| C | `--multi-optimized` + 同一 C100 | 25.386 | 1.4425 | 2.8849 |

C 相对 A 的 TPS 提升 17.17%，分轮为 12.10% 和 22.36%；相对 B 提升 3.28%，分轮为 3.05% 和 3.52%。C/B 同时包含宽相冻结、中间同步合并、查询保护和计数，不能归因给某一项。99.353% 是被后续值覆盖的**中间**写入占比，另有 176,229 次补写，不是全部 setter 的削减率。

三组都启用 `--awake-rocks`，只阻止发射后的投石机弹丸游戏实体休眠。活动刚体和战斗工作量不同，未采集发射与命中数。每组只有两个独立进程，不能把六个连续窗口当成六次独立重复，也不能据此预测普通世界或 Android 真机收益。

## 从问题定位到实现

| 要查的问题 | 先读 | 对应入口 |
| --- | --- | --- |
| 为什么局部清除热启动历史？ | [失稳复现](FLIGHT_RUN.md)、[局部试验](LOCAL_WARM_START.md)、[C100 实测](C100_GAME.md) | [宿主构建](../../../../3rd/jolt_adapter/CMakeLists.txt#L67)、[构建副本补丁](../../../../3rd/jolt_adapter/flight.cmake) |
| 谁接管世界，何时派发事件？ | [世界生命周期](../multi/REPORT.md)、[订阅时序](../multi/CONTACT_AUDIT.md) | [世界注册](../../../../3rd/jolt_adapter/world_registry.hpp)、[外层步进](../../../../3rd/jolt_adapter/multi.hpp)、[子步写回](../../../../3rd/jolt_adapter/replace_live.hpp)、[碰撞派发](../../../../3rd/jolt_adapter/contact_dispatch.hpp) |
| 为什么保持弹丸唤醒？ | [实体生命周期](LIFE_LONG.md)、[双组基线](AWAKE_CLEAN.md) | [夹具脚本](../../tools/awake_rocks.lua) |
| 整帧与物理时间如何区分？ | [整帧](FRAME_PROBE.md)、[工作量](WORK_PROBE.md)、[适配层分段](ADAPTER_PHASES.md) | [长测驱动](../../tools/soak.py)、[对比工具](../../tools/soak_compare.py) |
| 可以不维护 Bullet 宽相树吗？ | [二进制审计](BROADPHASE_BINARY_AUDIT.md)、[动态查询](QUERY_AUDIT.md)、[冻结对照](FREEZE_ABBA.md) | [冻结与恢复](../../../../3rd/jolt_adapter/dbvt_freeze.hpp)、[查询保护](../../../../3rd/jolt_adapter/queries.hpp)、[冻结校验](../../tools/freeze_counts.py) |
| 哪些位置写入能省？ | [写入计数](MOTION_COUNTS.md)、[同进程对照](MOTION_ABBA.md) | [暂存与补写](../../../../3rd/jolt_adapter/motion_batch.hpp)、[窗口与计数](../../../../3rd/jolt_adapter/motion_abba.hpp)、[覆盖校验](../../tools/motion_abba.py) |

[原生同步测试](../../adapter/tests/sync_test.cpp)直接检查中间值覆盖、休眠补写和恢复后新旧位置的射线命中。它不经过游戏窗口或 Lua，不能证明冻结期间允许查询。

## 设计与源码核对

- **P2，构建范围。** [宿主选项](../../../../3rd/jolt_adapter/CMakeLists.txt#L67) `DJ_WARM_CLEAR100` 默认关闭。只切换 [模块参数](../../tools/build_capture.py#L10) 不会启用 C100。复现 B/C 必须分别核对模块和实际映射的宿主。
- **P2，作用域。** [构建覆盖层](../../tools/multi_overlay.py) 将 `--multi-motion-abba` 设置为八窗交替、`--multi-optimized` 设置为六窗固定合并。窗口只控制目标世界的优化实验，不是游戏启动开关。冻结期间意外查询会中止实验；末窗恢复正控不证明任意查询命中等价。
- **P2，结果判读。** [测量校验](../../tools/soak.py#L291) 与 [退出校验](../../tools/soak.py#L498) 分开看。六局均 `validated_measurement=true`，原始 `validated_windows=false` 仅缺 butterfly，其他缺失不能照此豁免。六局测后均退出超时（驱动 1、游戏 -9），不能记作正常退出。

下一步按[设计文档](../../../../docs/bullet-jolt-compat-design.md)区分行为验收和发布条件。复查历史数据时保留原始目录；重跑使用新目录，不能用重编模块替代历史哈希。
