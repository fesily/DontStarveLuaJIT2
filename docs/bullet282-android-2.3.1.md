# Bullet 2.82 并行移植与 Android 2.3.1 对照

仓库中的[独立实现](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/README.md)支持四个可分别启用的阶段。`predictUnconstraintMotion(float)` 按刚体分块，`dispatchAllCollisionPairs` 并行处理具备独占流形的缓存碰撞对，`solveConstraints` 按独立物理岛批次并行，`integrateTransforms` 在排除连续碰撞扫掠和推测性接触恢复后分块更新刚体。每个阶段均在返回前等待任务完成。默认仅开启运动预测，尚未接入游戏。

## ARM64 求解与 Lua 批处理

独立库新增 `BULLET282_NEON_ROWS` 和 `BULLET282_LUA_CONTACTS`，均默认关闭。[复测命令](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/README.md#aarch64-rows-and-lua-observers)支持 Lua 5.1 和预编译 LuaJIT。下表为 Apple M4 的 Release 微基准，每次进程内轮换测量九轮，再取五次独立进程的中位数。尚未在 Android 设备上测量。

| 求解行，ns/次 | 原路径 | NEON | 耗时变化 |
|---|---:|---:|---:|
| 通用约束 | 7.94 | 6.94 | -12.5% |
| 法向下限 | 8.40 | 7.70 | -8.4% |
| 分离冲量 | 8.78 | 7.95 | -9.5% |

求解行基准将 [simd_rows.cpp](../tests/bullet282/simd_rows.cpp) 链接到 `BUILD_TESTING=OFF` 的库，去掉测试计数开销，计时含每行的输入重置。原 arm64 产物中可见编译器生成的两通道 XY 运算和单独的 Z 运算。新路径对单行内的速度写回使用 `fmul.4s` 和 `fadd.4s`，保留第四分量。单行点积仍由原表达式求值，约束行顺序保持不变。

随机差分和持续累积各执行一百万次。累积夹具会故意进入非有限数值区间，曾在索引 62313 发现两种 NaN 符号位。现在累计值或增量非有限时，在写回前退回原版整行。测试仍按位比较。普通求解与大岛并行求解都在 `SOLVER_SIMD` 开启时接入。

| 虚拟机，ns/事件 | 逐条调用 | 每八条进入后转发 | 直接批量累加 |
|---|---:|---:|---:|
| 仓库 Lua 5.1.5 | 38.46 | 60.99 | 28.80 |
| LuaJIT `1b261363` | 27.08 | 27.86 | 26.32 |

[Lua 基准](../tests/bullet282/lua_batch.cpp)每轮 65536 个事件。逐条和转发都调用同一 Lua 函数，直接消费版本在局部变量中累加后每批只写一次全局值。这项差异也计入耗时。LuaJIT 直接批量消费的五次结果为 14.91 到 26.95 ns，不能据此断言稳定提速。压力测试另覆盖 525825 条带尾批的合成事件，并在 42×42 盒体世界中对照逐条回调与并行窄相后的批量事件，逐项核对 12 个参数、顺序、线程和调用次数。

已有 Android 2.3.1 反汇编中，`0x857c04` 读取接触点 `+0x30/+0x20/+0x40/+0x98`，结合 `refreshContactPoints` 的坐标更新和寿命递增，对应 A 世界坐标、B 世界坐标、B 法线与接触寿命。`0x883284` 先压入两个无符号实体 ID，再压入这些字段。新桥接只供显式只读观察者使用，运行在 Lua 所在线程，批次只持有数值副本。普通 `OnPhysicsCollision` 仍逐条同步执行，未更改游戏二进制。

阶段 20 至 22 也已接入独立库。分别对应精确类型的复合形状惯量计算、显式创建前的世界数组预留、批量创建时丢弃旧邻接索引并按需重建。后两者需要明确批次边界，尚未改动游戏实体注册流程。

### 四行 NEON 与只读 FFI

[构建和复测](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/README.md#simd-and-contact-experiments)使用独立开关。这些是针对 2.82 的本地实验，默认关闭。以下为 Apple M4 Release 五次进程中位数。测试构建包含命中计数，结果仅反映对应夹具。

`BULLET282_NEON_PACKETS` 复用阶段 9 的依赖分层，仅在同层内聚集四行，按方向处理摩擦，保留原求解器数组布局。[大岛基准](../tests/bullet282/bench_giant.cpp)使用两层接触、十次迭代，每次进程内交替七轮。表中时间含接触转换、规划、迭代和写回。16386 个刚体的每层都留有尾行。

| 后端 | 刚体数 | 单行 NEON，ms | 四行 NEON，ms |
|---|---:|---:|---:|
| libdispatch | 16384 | 5.923 | 5.663 |
| libdispatch | 16386 | 6.223 | 5.906 |
| libdispatch | 32768 | 12.331 | 11.847 |
| OpenMP 四线程融合 | 16384 | 6.613 | 5.895 |
| OpenMP 四线程融合 | 16386 | 6.813 | 6.165 |
| OpenMP 四线程融合 | 32768 | 13.068 | 11.961 |

`NEON_CAPSULE` 的单叶复合胶囊碰撞从 62.8 到 61.7 ns。`NEON_AABB` 的 32768 个对象更新及碰撞对计算从 413.08 到 434.65 微秒，两组波动均较大。`NEON_MOTION` 的 512 个刚体各调用 20000 次阻尼从 56.017 到 55.109 ms，采用单独链接的无阻尼缓存构建，未测出预测和积分各自的收益。`X86_PROBE` 仅为独立点积实验，Rosetta 上 SSE2 差分通过，AVX2 未运行，尚无 Windows 原生结论。

[LuaJIT 缓冲区基准](../tests/bullet282/lua_buffer.cpp)启用 JIT，每轮 32768 条，七轮交替。四条路径按相同顺序累加全部字段，每轮计时后比对校验和。逐条调用为 32.74 ns/事件，八条变参转发为 84.28，32 条 FFI 转发为 69.65，直接遍历 FFI 数组并每批写回一次为 5.40。直接消费同时省去了逐事件 Lua 调用和全局写入，不能将全部差值归因于跨 VM 次数。该协议只允许可信只读观察者在回调期间借用指针。另用 42×42 盒体世界交替验证两种批格式，共 64 轮。

[同步筛选](../tests/bullet282/lua_filter.cpp)每轮 50000 条，已知一半事件无副作用且可跳过。Lua 5.1 从 40.16 到 26.29 ns/事件，LuaJIT 从 32.24 到 17.38。未知或不确定时仍逐条派发。20 万事件压力测试中，未知项收到了全部 20 万次回调。尚未验证游戏内有可依赖的注册状态来源，未接管 `OnPhysicsCollision`。

## 完整物理步对照

[完整物理步基准](../tests/bullet282/bench_steps.cpp)使用相互独立的复合胶囊对，每对由下方静态和上方动态刚体组成，各自持有一个带 Y 偏移的子形状。动态刚体禁用休眠，CCD 阈值为 0.001，步长为 1/60 秒。计时包含 `stepSimulation` 的碰撞检测、求解、积分和运动状态同步。普通接触回调在调用线程计数，窄相保留串行。场景没有 Lua、渲染或游戏逻辑。

在 Apple M4、macOS arm64、Release 标量构建上关闭 Bullet 内置计时。[三组构建](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/README.md#whole-step-comparison)分别关闭全部优化、仅开启预测接触筛选和单子节点优化、再开启四项并行开关。并行后端为 libdispatch。各组预热后每轮 30 步取平均，五轮取中位数。[对比脚本](../tests/bullet282/compare_steps.py)轮换三组执行顺序，运行三次再取中位数。单位为微秒。

| 刚体对 | 每步同步回调 | 串行基线 | 两项串行优化 | 再开并行 | 全开相对基线耗时变化 |
|---:|---:|---:|---:|---:|---:|
| 256 | 512 | 109.70 | 100.47 | 105.37 | -3.95% |
| 1024 | 2048 | 453.01 | 417.34 | 417.37 | -7.87% |
| 2048 | 4096 | 919.10 | 843.70 | 793.81 | -13.63% |
| 4096 | 8192 | 1911.27 | 1760.97 | 1670.06 | -12.62% |

256 对低于所有并行门槛，组间差异无法归因于工作线程。1024 对时两项串行优化已取得本次观察到的全部收益。2048 和 4096 对时，全开比两项串行优化分别再减少约 5.9% 和 5.2% 耗时。该场景有大量独立物理岛，不能据此推断游戏中的规模分布、线程门槛或帧率。

另在每档负载从冷缓存运行 24 步，在第五步首次接触回调中立即为动态刚体施加冲量。按顺序对回调对象、寿命、距离、位置、法线和步末动态刚体位姿、速度、命中比例、活动状态计算摘要，同时比较流形数和回调数。三组的 96 行跟踪输出一致。LLVM 16 的四线程 OpenMP 构建得到相同的输出摘要。完整跟踪还分别通过了全开配置的 TSan 和两项串行优化配置的 ASan、UBSan 检查。

## 样本与调用链

先从带符号的 macOS i386 DST `r181048` 出发。Ghidra MCP 中 `0x002d6784` 读世界的 `+0xe8` 计数和 `+0xf0` 指针，按刚体 `+0xd8` 的低两位过滤，调用 `applyDamping` 和 `predictIntegratedTransform`，后者写 `body+0x50`。用这组调用关系核对 Android 的同名符号。跨架构只沿用语义，各字段以目标指令为准。

目标为 Ghidra 项目 `/android_libDontStarve_2.3.1.so`，程序名 `libDontStarve.so`，AArch64 小端。磁盘样本 SHA-256 为 `b02c18ce0825712da334f68779bef6d0981e69fc913c96c1413a454dfdc08a6c`。本次导入的 Ghidra 地址等于 ELF 符号值加 `0x100000`，表中两列均为静态分析地址。

| 函数 | ELF 符号值 | Ghidra | 判断 |
|---|---:|---:|---|
| `btDiscreteDynamicsWorld::internalSingleStepSimulation` | `0xa027cc` | `0xb027cc` | 保留子步顺序和回调 |
| `btDiscreteDynamicsWorld::predictUnconstraintMotion` | `0xa0439c` | `0xb0439c` | 首选，函数长 136 字节 |
| `btRigidBody::applyDamping` | `0xa106e0` | `0xb106e0` | 保留原计算 |
| `btRigidBody::predictIntegratedTransform` | `0xa10544` | `0xb10544` | 保留原计算 |
| `btDiscreteDynamicsWorld::createPredictiveContacts` | `0xa02900` | `0xb02900` | 在计算临时变换前排除无需扫掠的刚体 |
| `btCollisionDispatcher::dispatchAllCollisionPairs` | `0x9cd88c` | `0xacd88c` | 缓存碰撞对调度入口 |
| `btCollisionDispatcher::defaultNearCallback` | `0x9cd1f8` | `0xacd1f8` | 保留原有过滤和碰撞算法 |
| `btCompoundCompoundCollisionAlgorithm::processCollision` | `0x9d3578` | `0xad3578` | 单子节点复合形状的同步快速路径 |
| `btCompoundCompoundLeafCallback::Process` | `0x9d4104` | `0xad4104` | 保留原有子形状过滤、缓存和接触生成 |
| `btDiscreteDynamicsWorld::solveConstraints` | `0xa03778` | `0xb03778` | 岛并行的单一调度入口 |
| `btSimulationIslandManager::buildAndProcessIslands` | `0xa0b0d0` | `0xb0b0d0` | 物理岛分组和回调 |
| `btSequentialImpulseConstraintSolver::solveGroup` | `0xa001fc` | `0xb001fc` | 求解器实例含可变状态 |
| `btDiscreteDynamicsWorld::integrateTransforms` | `0xa03e20` | `0xb03e20` | 第二个按刚体分块的候选，CCD 和接触恢复回退原函数 |

`internalSingleStepSimulation` 在预处理回调之后，`0xb02804` 从虚表地址点 `+0x118` 读取函数指针，`0xb02808` 间接调用。`_ZTV23btDiscreteDynamicsWorld` 在 `0xfd9748`，跳过两个表头项后地址点为 `0xfd9758`。第 35 槽（从零计）位于 `0xfd9870`，内容为 `0xb0439c`。随后 `0xb02830` 调用 `createPredictiveContacts`，`0xb02840` 进入碰撞检测。

## 最小布局核对

使用 Clang 的 AArch64 Android 目标、单精度 2.82 头、最小替代系统头生成记录布局和虚表。下表列出的读取和写入位置均与 Ghidra MCP 反汇编及磁盘 ELF 反汇编吻合。此检查仅覆盖本函数所需字段，其他类成员和完整 NDK 构建仍待验证。

| 用途 | 2.82 布局 | Android 2.3.1 指令位置 |
|---|---|---|
| `m_nonStaticRigidBodies.m_size` | `world+0x144` | `0xb043b0` |
| `m_nonStaticRigidBodies.m_data` | `world+0x150`，指针步长 8 | `0xb043d8` |
| `m_collisionFlags` | `body+0xe0`，掩码 `3` | `0xb043e0` |
| `m_interpolationWorldTransform` | `body+0x48` | `0xb043fc` |

`0xb043f4` 与 `0xb04404` 的两个调用经 PLT 分别解析到阻尼、变换预测。循环没有 `isActive()` 筛选，也没有 `integrateVelocities`。验证时应保留睡眠动态刚体、非零阻尼与尾块用例。实机接入前还需检查游戏对工作线程浮点环境的设置、实际刚体数量分布、结果一致性和整帧耗时。

## StarveJIT 对照

[StarveJIT Linux 实现](https://github.com/f1sherb0y/StarveJIT/blob/8192ecc3f3bdef81b17b7dc1f4d5351de53a316c/dst/sj_dst_opt_linux.c) 的 Opt 42 和 Opt 48 使用自己的线程池、碰撞对分类、物理岛任务和独立求解器，复用游戏中的 Bullet 计算函数。相关[提交](https://github.com/f1sherb0y/StarveJIT/commit/a7c1c5fae46344b37e65ba2e7d78d5a50053d8e9)描述了这套四线程实现。公开代码支持自定义调度这一判断，无法仅凭实现推断所有算法的来源。

窄相的对象池和 `m_manifoldsPtr` 增删由调用线程负责。`integrateTransforms` 中的连续碰撞查询、全局计数器写入和跨刚体冲量仍由原版串行路径处理。

### 分阶段接入

依据 [StarveJIT `a8d38f1`](https://github.com/f1sherb0y/StarveJIT/blob/a8d38f180a2a5970a3cfe378d3c9ae9620f8c172/dst/sj_dst_opt_linux.c) 在 2.82 独立库中分十九阶段接入优化，均默认关闭。[构建命令和授权说明](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/README.md#starvejit-adaptations)随库保留。游戏端尚未安装替换。

1. [LPT 调度](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/src/BulletDynamics/Dynamics/btParallelIslandSolver.cpp)使用 2.82 原有整批任务。流形多的批次优先分给累计负载最小的工作线程，权重相同按原始索引排序，空接触尾批计 1。每个线程按原顺序处理分到的批次。均匀负载、短尾批和估算峰值未下降时继续轮询。
2. [阻尼与预测](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/src/BulletDynamics/Dynamics/btRigidBody.cpp)分别对应 Android Ghidra `0xb106e0` 和 `0xb10544`。每个工作线程分别按线性、角向阻尼与步长的位模式缓存上次结果，要求线程浮点环境稳定。只有角速度是正零、旋转基矩阵与标准单位矩阵逐位相同且步长在 `(0, 1]` 时才跳过旋转计算。其他姿态仍然经历四元数归一化。[测试](../tests/bullet282/motion_kernels.cpp)逐位比较速度、位置和基矩阵。
3. [并查集](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/src/BulletCollision/CollisionDispatch/btUnionFind.cpp)仅在各元素自成一岛时跳过快排，保留 `m_sz` 中的对象索引。[流形排序](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/src/BulletCollision/CollisionDispatch/btSimulationIslandManager.cpp)只对至少 256 个流形、编号唯一且编号空间不超过流形数两倍的数组进行线性分桶。发现重复或越界编号时，原数组仍未写入，交给 2.82 快排。[回归测试](../tests/bullet282/island_sort.cpp)检查回退前的输入顺序。
4. [混合约束岛](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/src/BulletDynamics/Dynamics/btParallelIslandSolver.cpp)借鉴 Opt 72A-2。保留 2.82 的约束快排和批次边界，带关节的批次按原顺序在调用线程执行，其余批次可并行。详见[压力测试和复测命令](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/README.md#mixed-islands-and-stress-tests)。
5. [碰撞对邻接索引](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/src/BulletCollision/BroadphaseCollision/btPairAdjacency282.h)借鉴 Opt 5。按代理查找要清理或删除的碰撞对，保留同步回调和原版数组顺序。详见[构建与专项测试](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/README.md#pair-adjacency)。
6. [平面接触](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/README.md#plane-contacts)借鉴 Opt 21B，保留原子算法和流形所有权，优化单叶树遍历与局部竖直支撑点计算。
7. [DBVT 并行遍历](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/README.md#deferred-dbvt)借鉴 Opt 55A，限调用方已开启延迟整树碰撞的情况。
8. [大批次接触转换](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/README.md#large-contact-batches)借鉴 Opt 72A-5，分区填写法向和摩擦约束，按原接触顺序热启动。
9. [大岛约束迭代](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/src/BulletDynamics/ConstraintSolver/btGiantSolver282.h)借鉴 Opt 71C-2，按刚体依赖分层，同层并行。
10. [包围盒更新](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/src/BulletCollision/CollisionDispatch/btParallelAabb282.h)借鉴 Opt 55C、21D、59C-1，使用原形状函数，并行计算包围盒及包含关系，按对象原序提交。
11. [刚体运动](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/src/BulletDynamics/Dynamics/btFastMotion282.h)借鉴 Opt 69B，简化单位基下的惯性张量、无旋转离散积分及休眠处理。
12. [DBVT 批处理](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/src/BulletCollision/BroadphaseCollision/btDbvtBulk282.cpp)借鉴 Opt 71C-1 和 70A-4，支持批量创建、唤醒及碰撞对清理游标优化。
13. [首次接触](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/src/BulletCollision/CollisionDispatch/btNewPairs282.cpp)借鉴 Opt 55B 和 70A-2，并行分类，调用线程按原序创建算法和流形，工作线程调用原版几何算法。
14. [大岛迭代调度](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/src/BulletDynamics/ConstraintSolver/btGiantSolver282.h)部分移植 Opt 73D-4，OpenMP 多轮迭代共用一个并行区域。
15. [流形数组预留](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/src/BulletCollision/CollisionDispatch/btNewPairs282.cpp)移植 Opt 74B-3，沿用原版分配器。
16. [物理岛求解器复用](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/src/BulletDynamics/Dynamics/btParallelIslandSolver.cpp)借鉴 Opt 42D，在调用线程保留最多四个独立求解器。
17. [临时数组复用](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/src/LinearMath/btScratch282.h)借鉴 Opt 42C/D，覆盖首次接触、AABB、DBVT、岛分组和大岛求解。
18. [量化网格空查询](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/src/BulletCollision/BroadphaseCollision/btQuantizedBvh.cpp)借鉴 Opt 59D-2，保留原版流形刷新及回调。
19. [大岛完整融合](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/src/BulletDynamics/ConstraintSolver/btGiantSolver282.h)借鉴 Opt 73D-4，OpenMP 在接触转换与迭代间复用同一组线程。

Ghidra MCP 从 macOS i386 `r181048` 的三个带符号入口出发，对照 Android 2.3.1 的同名函数。各 Android 入口前 32 字节均与磁盘 ELF 一致。

| 函数 | macOS 参考 | Android ELF | Android Ghidra |
|---|---|---|---|
| `btUnionFind::sortIslands` | `0x2a9cfc` | `0xa0b940` | `0xb0b940` |
| `btSimulationIslandManager::buildAndProcessIslands` | `0x2a8ef2` | `0xa0b0d0` | `0xb0b0d0` |
| 流形 `quickSortInternal<btPersistentManifoldSortPredicate>` | `0x2a92b0` | `0xa0b46c` | `0xb0b46c` |

Android 并查集在 `+0x4` 读取数量，`+0x10` 读取数据，每个元素占 8 字节。分岛管理器在 `buildIslands` 后对 `this+0x28` 的流形数组调用快排。快排从流形 `+0x308` 和 `+0x310` 取得对象，再读对象 `+0xe4` 的岛号，分区时会交换同号元素。游戏接入时应只在完整数组上尝试快速排序，递归子区间保持原逻辑。静态核对尚未覆盖实机 ABI、线程浮点环境或性能。

### 阶段五的函数替换边界

Ghidra MCP 从 macOS i386 `r181048` 带符号函数出发，核对 Android 2.3.1 的同名函数和调用链。下表各 Android 入口前 32 字节均与磁盘 ELF 一致。

| 函数 | macOS 参考 | Android ELF | Android Ghidra |
|---|---|---|---|
| `btCollisionWorld::removeCollisionObject` | `0x2994ba` | `0xa05938` | `0xb05938` |
| `btDbvtBroadphase::destroyProxy` | `0x28cef8` | `0x9c69e4` | `0xac69e4` |
| `cleanProxyFromPairs` | `0x28ea94` | `0x9caef8` | `0xacaef8` |
| `removeOverlappingPairsContainingProxy` | `0x28eadc` | `0x9caf5c` | `0xacaf5c` |
| `internalAddPair` | `0x28ebd4` | `0x9cb084` | `0xacb084` |
| `removeOverlappingPair` | `0x28eddc` | `0x9cb304` | `0xacb304` |
| `processAllOverlappingPairs` | `0x28effe` | `0x9cb574` | `0xacb574` |
| `growTables` | `0x28e796` | `0x9caa4c` | `0xacaa4c` |
| `sortOverlappingPairs` | `0x28f086` | `0x9cb628` | `0xacb628` |

移除对象时，先对 `object+0xc0` 的代理调用缓存虚表 `+0x50` 清理算法。随后 DBVT 从 `this+0xe0` 取得缓存，经虚表 `+0x20` 删除关联对，再释放代理。两次查询原本都通过虚表 `+0x60` 逐项扫描。代理 UID 在 `+0x18`。哈希缓存的对数、容量、数据分别在 `+0xc/+0x10/+0x18`，每对 32 字节。哈希桶数据在 `+0x48`，`m_next` 长度和数据在 `+0x5c/+0x68`，ghost 回调在 `+0x78`。

函数级接入需要同时覆盖两次查询、`internalAddPair` 和 `removeOverlappingPair`，并核对所有内联写入点、扩容、排序与游戏分配器。独立库把索引放在 `m_next` 扩展区，每个容量槽额外 20 字节，另加 4 字节计数器。扩容时原 `growTables` 重置长度，排序时原逻辑先移除全部对再重新插入。删除时按原索引升序处理，并反复检查末项换入的空位。原始单对删除仍负责清理算法和同步 ghost 通知。未启用 StarveJIT 的 DBVT 延迟碰撞选项。

在 Apple M4 上比较全关和仅开启 `BULLET282_PAIR_ADJACENCY` 的 Release 构建，关闭内置计时。链式排列的碰撞对中删除 512 个互不相邻的内部代理，共移除 1,024 对，含首次建索引，不含预填。每组取 5 至 15 次的中位数，交替运行两种构建五轮，再取中位数。单位为微秒。

| 初始对数 | 原始扫描 | 邻接索引 | 加速倍数 |
|---:|---:|---:|---:|
| 4,096 | 1,448.4 | 29.6 | 48.9 |
| 16,384 | 6,326.3 | 55.7 | 113.6 |
| 65,536 | 25,591.4 | 145.1 | 176.4 |

收益限于代理批删。16,384 对下，预热后交替删除和补回一半碰撞对共 16 轮，耗时由 1,683.6 增至 1,876.5 微秒。索引持续有效时，反复增删同一末项的单次操作由 3.0 增至 4.4 纳秒。为控制开销，连续变更达到容量四分之一且没有新的索引查询时停止维护，后续按需重建。容量保留到缓存释放。实际启用前仍需采样游戏的代理批删频率和碰撞对变更量。

libdispatch 和四线程 OpenMP 的全开构建各通过 13 项 CTest，原始全关构建通过 8 项。三项新增测试在单独开启索引、ASan/UBSan 和 TSan 下均通过。两个 Release 后端和 ASan/UBSan 的 16 种子长测分别命中 30,635 次索引删除查询，含确定性用例和零匹配查询。原始全关和两个全开后端的两组逐步轨迹共 192 行一致。独立 DBVT 世界另做了 1,536 次对象移除与重新加入，逐轮核对碰撞对、流形顺序、接触距离和寿命。以上均为主机合成负载。

### 阶段六与七的函数替换边界

Ghidra MCP 先读取带符号的 macOS i386 `r181048`，再对照 Android 2.3.1 的函数体。以下 Android 入口各取 32 字节与本地 ELF 比较，全部相符。

| 函数 | macOS 参考 | Android ELF | Android Ghidra |
|---|---|---|---|
| `btCompoundCollisionAlgorithm::processCollision` | `0x29ec0c` | `0x9d25d8` | `0xad25d8` |
| `btCompoundLeafCallback::ProcessChildShape` | `0x29f6c2` | `0x9d2c34` | `0xad2c34` |
| `btDbvt::collideTV` | `0x28dbc4` | `0x9c66f8` | `0xac66f8` |
| `btConvexPlaneCollisionAlgorithm::processCollision` | `0x2a619c` | `0x9d72fc` | `0xad72fc` |
| `btConvexConvexAlgorithm::processCollision` | `0x2a34b4` | `0x9cf1ec` | `0xacf1ec` |
| `btSphereSphereCollisionAlgorithm::processCollision` | `0x2a956c` | `0x9d89fc` | `0xad89fc` |
| `btDbvtBroadphase` 构造函数 | `0x28ccd8` | `0x9c63c4` | `0xac63c4` |
| `btDbvtBroadphase::setAabb` | `0x28d0e8` | `0x9c6fa8` | `0xac6fa8` |
| `btDbvtBroadphase::collide` | `0x28d4b8` | `0x9c778c` | `0xac778c` |

平面接触优先考虑 `0xad25d8` 和 `0xad72fc`。Android `collideTV` 对非空树先申请 512 字节、16 字节对齐的遍历栈。单叶树可以直接做原交集测试并调用叶回调。保留子算法缓存、过滤、两次热接触刷新及末尾清理。局部方向精确为正负 Y 时，对原生球和 Y 胶囊简化支撑点，保留 2.82 的 margin 运算顺序。实机仍需确认原生形状身份、分配器与 ABI。2.82 和 Android 已有球对球、胶囊对胶囊的解析分支。Opt 21A 对平行重叠胶囊取重叠区中点，会改变接触力臂，未接入。球对胶囊仍走原算法。

DBVT 的候选入口为 `0xac778c`。Android 构造函数将 `+0x11d` 初始化为零，默认由 `setAabb` 及时查询固定树和动态树。只有该字节非零时，`collide` 才整树遍历动态与固定树、动态树与自身。独立库保留默认值。尚未通过实机采样确认游戏是否进入延迟路径。并行时按原版深度优先访问顺序拆分子树，调用线程按顺序提交，包括重复和被过滤的候选对。单次遍历最多暂存 4 MiB，任一子任务溢出则在提交前回退。过滤和 ghost 回调期间树结构与节点包围盒需保持稳定。

### 平面与宽相实测

Apple M4、Release 标量构建，关闭 Bullet 内置计时。每组单独启用对应开关，在同一已预热场景交替切换路径。时间均为微秒。平面场景有 2,048 个单叶复合对象，每次检测均有 4,096 次同步回调。每轮十次，七轮取中位数，独立运行五次再取中位数。

| 对平面形状 | 原分发 | 优化分发 | 原完整检测 | 优化完整检测 |
|---|---:|---:|---:|---:|
| 球 | 288.73 | 196.04 | 320.91 | 229.16 |
| 竖直胶囊 | 313.72 | 206.77 | 346.13 | 242.13 |
| 倾斜胶囊 | 320.33 | 248.84 | 354.67 | 281.85 |

延迟 DBVT 在 4,096 个动态代理时多次变慢，故将并行门槛设为 8,192。下表只计 `calculateOverlappingPairs`，每次先在计时外刷新全部 AABB。每轮九次，五轮取中位数，独立运行三次再取中位数。每两个代理形成一个热缓存碰撞对。

| 动态代理 | 布局 | 串行 | libdispatch |
|---:|---|---:|---:|
| 8192 | 网格 | 123.30 | 98.30 |
| 8192 | 四簇 | 107.85 | 95.15 |
| 8192 | 八簇 | 112.68 | 95.63 |
| 16384 | 网格 | 299.48 | 209.03 |
| 16384 | 四簇 | 294.58 | 194.31 |
| 16384 | 八簇 | 252.05 | 181.49 |

专项长测对照 131,072 帧复合形状回调与流形状态，100,020 次几何查询中 45,693 次命中支撑点优化。宽相长测在 8,192 个动态代理和 4,096 个逐步转入固定树的代理上随机移动，核对两次并行提交、过滤和 ghost 通知顺序、调用线程及缓存顺序。另用 2,048 个完全重叠的代理加 6,144 个孤立代理触发回退，2,096,128 次过滤调用的数量和顺序摘要一致。libdispatch 和四线程 OpenMP 全开构建各通过 17 项 CTest。两种构建的 192 行完整步轨迹均与全关基线一致，该轨迹只覆盖原有复合胶囊场景。以上均为主机合成负载，尚无 Android 帧率数据。

### 阶段八与九的函数替换边界

Ghidra MCP 从 macOS i386 `r181048` 的带符号函数出发，对照 Android 2.3.1 的 `btSequentialImpulseConstraintSolver`。以下各 Android 入口前 32 字节与磁盘 ELF 相符。

| 函数 | macOS 参考 | Android ELF | Android Ghidra |
|---|---|---|---|
| `getOrInitSolverBody` | `0x2ce006` | `0x9fbeec` | `0xafbeec` |
| `setupContactConstraint` | `0x2ce472` | `0x9fc214` | `0xafc214` |
| `convertContact` | `0x2ced4c` | `0x9fcb88` | `0xafcb88` |
| `convertContacts` | `0x2cfe9c` | `0x9fde98` | `0xafde98` |
| `solveGroupCacheFriendlySetup` | `0x2cfed8` | `0x9fdee8` | `0xafdee8` |
| `solveSingleIteration` | `0x2d0ebc` | `0x9fefdc` | `0xafefdc` |
| `solveGroupCacheFriendlySplitImpulseIterations` | `0x2d172a` | `0x9ff9e4` | `0xaff9e4` |
| `solveGroupCacheFriendlyIterations` | `0x2d183c` | `0x9ffb40` | `0xaffb40` |
| `solveGroupCacheFriendlyFinish` | `0x2d1910` | `0x9ffc34` | `0xaffc34` |

优先评估 `convertContacts`。Android `Setup` 通过虚表 `+0x38` 调用它，随后初始化顺序数组。`convertContact` 会修改接触点的摩擦方向，因此转换前检查流形指针唯一性。调用线程先按原顺序解析刚体 ID、统计有效点并预分配行。工作线程复用原转换函数，关闭热启动。调用线程随后逐点重放法向和切向冲量，避免分线程累加造成浮点舍入差异。至少 3,072 个流形且有 3,072 个有效点才尝试并行。

第二个候选是 `solveGroupCacheFriendlyIterations`。Android 经虚表 `+0x40` 先执行分离冲量，再经 `+0x50` 逐次迭代。保留 `Finish` 回写。独立实现按两个端点中最后使用的层号安排下一行。共享任一刚体的行保持相对顺序，双摩擦方向在同一任务中依次处理。最多八层，平均每层至少 2,048 行。单摩擦方向至少 16,384 行，双方向至少 8,192 行。长链、关节、滚动摩擦行、随机顺序以及交错模式保留原迭代。两项开关独立，迭代回退时仍可并行转换。

Android 从对象 `+0xe8` 取 companion ID，求解器刚体池数据在 `+0x18`，接触池数量和数据在 `+0x2c/+0x38`，摩擦池在 `+0x6c/+0x78`。刚体、约束行、接触点步长分别为 `0xf8`、`0xa0`、`0xc0`。约束行的摩擦索引及两个刚体 ID 在 `+0x94/+0x98/+0x9c`。用最小替代头和 Clang `aarch64-linux-android24` 编译关闭新开关的求解器翻译单元，刚体与约束行大小、索引和刚体 ID 偏移相符。该检查只覆盖布局，尚无完整 NDK 链接或 Android 并行运行结果。

### 大岛实测

Apple M4，Release 标量构建，关闭 Bullet 内置计时，在全开构建中仅切换阶段八和九。每组独立运行五次，取各次中位数的中位数。下表为人工单岛 `solveGroup` 的微秒数，每组预热后交替测七轮，单摩擦方向、十次迭代、启用热启动和分离冲量。两层环先提交偶数边再提交奇数边，顺序链依次提交相邻边。只有 16,384 刚体的两层环进入并行迭代。

| 后端 | 刚体与布局 | 两项关闭 | 仅转换 | 仅迭代 | 两项开启 |
|---|---|---:|---:|---:|---:|
| libdispatch | 4096 两层环 | 1308.13 | 1239.63 | 1308.88 | 1256.50 |
| libdispatch | 8192 两层环 | 2986.88 | 2610.42 | 3030.00 | 2600.29 |
| libdispatch | 16384 两层环 | 7364.75 | 6261.50 | 7029.96 | 6062.88 |
| libdispatch | 16384 顺序链 | 9004.38 | 8144.63 | 8951.50 | 8134.79 |
| 四线程 OpenMP | 16384 两层环 | 6762.54 | 6783.75 | 5935.83 | 6002.46 |
| 四线程 OpenMP | 16384 顺序链 | 8606.04 | 8354.79 | 8568.33 | 8385.25 |

[密集网格](../tests/bullet282/giant_world.cpp)使用两个独立的 `btDiscreteDynamicsWorld`。每步前恢复 4,096 个球的位置和速度，保留流形缓存，每步核对 8,064 次同步回调。每次预热五步后交替测量 41 步，包含回调记录，排除重置与比对。每步命中一次并行转换，迭代保持串行。libdispatch 从 4,283.83 降至 3,926.00 微秒，四线程 OpenMP 从 4,476.62 降至 4,234.88 微秒。这里没有游戏脚本或渲染开销。

[求解器长测](../tests/bullet282/giant_solver.cpp)使用固定种子，对十二种输入各重复八次，每次连续求解三步。覆盖两层环、顺序链、共享固定体、重复流形、空流形、多点、两种摩擦方向、热启动与回退分支。密集网格长测逐帧对照 120 步。libdispatch 和四线程 OpenMP 全开构建各通过 19 项 CTest，全关构建通过 8 项。原有两组共 192 行完整步轨迹与全关基线一致。专项测试另行断言两个新分支的命中与回退。

### 阶段十至十二的函数替换边界

Ghidra MCP 先核对 macOS i386 `r181048` 的带符号实现，再对照 Android 2.3.1。下表各 Android 入口前 32 字节均与磁盘 ELF 一致。

| 函数 | macOS 参考 | Android ELF | Android Ghidra |
|---|---|---|---|
| `btCollisionWorld::updateAabbs` | `0x299404` | `0xa05830` | `0xb05830` |
| `btCollisionWorld::updateSingleAabb` | `0x29922a` | `0xa05528` | `0xb05528` |
| `btRigidBody::updateInertiaTensor` | `0x2d7d28` | `0xa1045c` | `0xb1045c` |
| `btDiscreteDynamicsWorld::updateActivationState` | `0x2d5a06` | `0xa032bc` | `0xb032bc` |
| `btDbvtBroadphase::createProxy` | `0x28cdb4` | `0x9c65a4` | `0xac65a4` |
| `btDbvtBroadphase::calculateOverlappingPairs` | `0x28d498` | `0x9c7760` | `0xac7760` |

阶段十优先评估 `updateAabbs`。Android 从 `world+0xc/+0x18` 取对象数量和数据，按 `+0x70` 和对象 `+0xec` 选择更新对象。`updateSingleAabb` 从 `+0x40` 读取连续检测开关，合并当前与插值包围盒，通过宽相虚表 `+0x20` 更新代理。独立库保留形状原算法和调用线程上的提交顺序。对自定义过滤器、ghost 回调、未知形状和动态包围盒超限保留原循环。普通 Lua 接触回调保持原样。

阶段十一可分别评估上表的惯性、激活函数和已有的 `integrateTransforms`。保留 `proceedToTransform` 和 CCD 扫掠。阶段十二清理循环位于 `collide`（`0xac778c`）。`createProxy` 检查 `+0x11d`，立即模式先查动态树再查固定树。唤醒时 `setAabb` 的顺序相反。批量实现按原调用次序筛选当时可见的代理，保留被过滤和重复候选的计数。阶段十和十二同时开启时，连续固定代理可自动成批唤醒。批量创建需要上层持有完整批次并调用 `btDbvtCreateBatch282`，单独替换 `createProxy` 无法确定批次结束位置。

### 阶段十至十二实测

Apple M4，macOS arm64，Release 标量，libdispatch，关闭 Bullet 内置计时。各构建只开对应阶段，在同一程序中切换新旧路径。以下单位为微秒。AABB 每次预热后交替测十二次取平均，DBVT 每次先批量再原版，两者各独立运行五次取中位数。运动场景使用两个独立世界，每轮 300 步，七轮交替先后次序取中位数。各行计时范围不同，不能相加或换算游戏帧率。

| 计时范围 | 规模 | 原路径 | 优化路径 |
|---|---:|---:|---:|
| 已预热 `updateAabbs` | 4,096 对象 | 85.70 | 73.12 |
| 已预热 `updateAabbs` | 8,192 对象 | 282.49 | 148.76 |
| 已预热 `updateAabbs` | 32,768 对象 | 2,450.88 | 1,083.55 |
| `stepSimulation` 刚体运动场景 | 2,048 刚体 | 1,222.43 | 1,191.50 |
| 新建 DBVT 代理 | 8,192 个 | 3,371 | 2,424 |
| 唤醒及移动固定代理 | 4,096 个 | 2,989 | 2,003 |

[AABB 长测](../tests/bullet282/aabb.cpp)对照 32,768 个对象的 64 帧，另测过滤回调即时修改后续对象和超限回退。[运动长测](../tests/bullet282/fast_motion.cpp)对照 4,096 个刚体的 180 帧，另以 2,048 个刚体直接验证离散积分。[DBVT 长测](../tests/bullet282/dbvt_bulk.cpp)打乱唤醒顺序，执行 80 轮销毁与清理，另验证 40 个重叠代理导致的暂存溢出。三项长测均通过单项构建、全开 libdispatch、四线程 OpenMP、ASan/UBSan 和 TSan。全开两后端各通过 22 项 CTest，全关基线通过 8 项，两组共 192 行完整物理步轨迹与基线一致。[开关和复测命令](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/README.md#bounds-motion-and-bulk-dbvt)随库提供。尚未进行 Android 实机验证。

### 阶段十三至十五

Ghidra MCP 先从 macOS i386 `r181048` 的带符号函数确认调用关系，再核对 Android 2.3.1 的反编译结果和磁盘 ELF。下列三个入口的前 32 字节逐一匹配。

| 函数 | macOS 参考 | Android ELF | Android Ghidra |
|---|---|---|---|
| `btCollisionDispatcher::findAlgorithm` | `0x298888` | `0x9cd784` | `0xacd784` |
| `btCollisionDispatcher::getNewManifold` | `0x298560` | `0x9cd450` | `0xacd450` |
| `btBoxBoxCollisionAlgorithm::processCollision` | `0x295274` | `0x9d46d0` | `0xad46d0` |

阶段十三和十五的候选入口为 `dispatchAllCollisionPairs`（`0xacd88c`）。`findAlgorithm` 经形状类型表调用工厂，`getNewManifold` 维护分发器 `+0x14/+0x18/+0x20` 的流形数、容量和指针数组。保留这两个函数在调用线程上的分配顺序。盒体算法从 `+0x18` 取得流形，调用检测器后按所有权刷新。胶囊算法原本在首次处理时才申请流形，独立库在分派工作前完成这次申请。未改变对象布局。

每批要求 4,096 至 8,192 个连续、尚无算法的候选对。支持盒对盒、球对球、解析胶囊对胶囊，以及两侧均为单叶复合体的对应组合。复合体保留相对坐标树相交和世界包围盒两次检查。预检失败整批回退。普通接触回调或只读观察者存在时均关闭首次接触并行，因此常规 Klei Lua 回调路径不享受此项加速。阶段十五仅在预检通过且预计新增至少 64 个流形、总数不超过 131,072 时按原倍增策略预留数组。未移植全局 slab 分配器。

阶段十四的函数边界为 `solveGroupCacheFriendlyIterations`（`0xaffb40`）。OpenMP 在分离冲量、法向和摩擦迭代之间复用同一组线程，每个依赖层末保留同步。接触转换、按原顺序热启动及分层仍独立完成。libdispatch、单线程和已有 OpenMP 并行区域沿用阶段九调度。

Apple M4 上的 Release 标量测试，每组运行五次，每次预热后交替计时七轮，取各次中位数的中位数。单位为微秒。前四行只计 `dispatchAllCollisionPairs`，每次使用新场景。全开构建的对照保留单子节点等已有优化。最后一行比较已开启阶段八、九时的 `solveGroup`。

| 场景 | 对照 | 新路径 | 耗时变化 |
|---|---:|---:|---:|
| libdispatch 单开十三，8,192 对盒体 | 1551.62 | 901.75 | -41.9% |
| libdispatch 单开十三，8,192 对复合胶囊 | 1394.71 | 1139.17 | -18.3% |
| libdispatch 全开，8,192 对盒体 | 1566.04 | 996.12 | -36.4% |
| libdispatch 全开，8,192 对复合胶囊 | 1263.96 | 1293.67 | +2.4% |
| 四线程 OpenMP，16,384 刚体两层环 | 6025.75 | 5909.21 | -1.9% |

[首次接触长测](../tests/bullet282/new_pairs.cpp)对四类场景各做 24 轮随机冷热混排，覆盖分离、重接触、形状替换和 129 个共点刚体共享的 8,192 个碰撞对。逐项比较流形次序、子索引、接触寿命、距离和向量四分量。退化胶囊的 `btPlaneSpace1` 仅写三个分量，现将法线第四分量初始化为零。[回退测试](../tests/bullet282/new_pairs_guards.cpp)检查回调线程、即时修改、工厂覆盖、子形状过滤和预留容量复用。[大岛测试](../tests/bullet282/giant_solver.cpp)在连续三步的中间一步关闭融合，检查并行区域次数和逐步状态。

全开 libdispatch 和四线程 OpenMP 各通过 24 项 CTest，全关通过 8 项。两组共 192 行物理轨迹与全关一致。首次接触长测通过两个后端和 libdispatch 的 ASan/UBSan、TSan。阶段十四另以 AppleClang 21、配套 ASan/UBSan 和 LLVM 16 的 libomp 通过四线程求解器长测。LLVM 16 自带的 ASan 在本机初始化失败。TSan 未覆盖 OpenMP 融合区域。关闭测试后的 OpenMP 静态库不含新增测试入口。

复合胶囊在全开构建中耗时增加，保留默认关闭。[构建和复测命令](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/README.md#first-contacts-and-fused-iterations)随库提供。尚未在 Android 实机测量。

### 阶段十六至十九

Ghidra MCP 先核对 macOS i386 `r181048` 的带符号入口，再按 Android 2.3.1 ELF 同名符号交叉核查反编译。下表四个 Android 入口的前 32 字节均与磁盘样本一致。

| 函数 | macOS 参考 | Android ELF | Android Ghidra |
|---|---|---|---|
| `btConvexConcaveCollisionAlgorithm::processCollision` | `0x2a2392` | `0x9d14c0` | `0xad14c0` |
| `btBvhTriangleMeshShape::processAllTriangles` | `0x2aad72` | `0x9da840` | `0xada840` |
| `btQuantizedBvh::reportAabbOverlappingNodex` | `0x290da8` | `0x9dd650` | `0xadd650` |
| `btSequentialImpulseConstraintSolver::solveGroup` | `0x2d1d4c` | `0xa001fc` | `0xb001fc` |

阶段十六沿用 `solveConstraints`（`0xb03778`）的批次边界。调用线程拥有求解器，嵌套请求使用独立实例。默认分配器创建的缓存在线程退出时仍通过默认分配器释放。求解器内部数组可能保留峰值容量至线程退出。阶段十七只保留各类数组的有限容量，重入时另行分配。

阶段十八优先考虑 `0xad14c0`，原函数把 `this+0x30/+0x40` 的查询边界传给形状虚表 `+0x80`，随后刷新已有接触点。量化 BVH 的节点数和数组指针在 `+0x3c/+0xb8`，每个节点 16 字节。独立库只对原生量化无栈网格执行空查询，未命中仍刷新流形，可能命中则执行原三角遍历。UBSan 在 2.82 建树时发现量化上界浮点值可能超出 16 位范围，已改为先转宽无符号整数，再取低 16 位。这项修正也适用于关闭优化的构建。

阶段十九需要跨过 `solveGroup` 的准备和迭代边界。Android 虚表调用顺序为 `+0x58`、`+0x60`、`+0x48`。独立库只在原版求解器无关节、无调试绘制且满足阶段八和九条件时融合。调用线程按原序热启动并生成依赖层。分层失败复用已转换的约束，避免重复施加冲量。单线程、嵌套 OpenMP 和 libdispatch 保留原有调度。

Apple M4 Release 标量测试，五次独立运行取中位数。前两阶段使用成对构建，均开启岛并行、LPT、首次接触、单子节点和流形预留，仅切换十六与十七。网格在同一场景切换阶段十八，预热后交替测七轮，每轮一万次分发。阶段十九使用四线程 OpenMP 全开构建，对照保留阶段十四。

| 场景 | 对照 | 启用 | 耗时变化 |
|---|---:|---:|---:|
| 偏载八条接触链，LPT | 172.91 us | 164.55 us | -4.8% |
| 8192 对盒体首次接触 | 1004.29 us | 1013.58 us | +0.9% |
| 8192 对复合胶囊首次接触 | 1322.58 us | 1335.83 us | +1.0% |
| 网格内部空洞 | 61.40 ns | 72.92 ns | +18.8% |
| 网格已有接触 | 5056.12 ns | 5070.13 ns | +0.3% |
| 16384 刚体两层环，完整融合 | 5827.46 us | 5779.33 us | -0.8% |

全关通过 8/8，libdispatch 通过 27/27，四线程 OpenMP 通过 30/30。两个后端各有两组 96 行物理轨迹与全关一致。[岛复用](../tests/bullet282/island_reuse.cpp)检查 2048 帧差分、预热后求解器分配、重复建销世界及更换分配器后的线程退出。[临时数组](../tests/bullet282/scratch.cpp)覆盖重入、并发及超限释放。[网格](../tests/bullet282/bvh_reject.cpp)覆盖随机网格、退化三角形、旋转、空洞、接触寿命及派生类回退。[大岛](../tests/bullet282/giant_solver.cpp)区分进入分层与完成融合，并覆盖单线程、嵌套和 2/1/4 线程切换。

libdispatch 的五项专项检查通过 ASan/UBSan 和 TSan。OpenMP 另通过 ASan/UBSan 大岛长测及线程切换测试，未用 TSan 覆盖融合区。阶段十八的预检在上述两种负载均未取得加速。所有结果限于主机合成测试，尚未完成 Android 游戏接入或实机测量。[构建及复测命令](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/README.md#workspace-reuse-mesh-queries-and-fused-solves)。

### 分阶段实测

沿用上面的 Apple M4 完整物理步场景，关闭 Bullet 内置计时。同一轮运行五组构建，各阶段累加开关。表中为每步微秒数，最后一列以接入 StarveJIT 前已开启六项优化的构建为基线。五组的 96 行逐步轨迹完全一致，包括同步碰撞回调顺序和第 5 步的即时冲量。

| 碰撞对 | 原始串行 | 接入前 | 加 LPT | 再加阻尼缓存和零角速度预测 | 再加岛排序 | 相对接入前 |
|---:|---:|---:|---:|---:|---:|---:|
| 256 | 108.09 | 103.32 | 101.92 | 96.03 | 97.75 | -5.39% |
| 1024 | 449.51 | 371.07 | 371.22 | 366.39 | 359.59 | -3.09% |
| 2048 | 905.13 | 692.30 | 704.12 | 702.24 | 679.80 | -1.81% |
| 4096 | 1861.16 | 1390.64 | 1385.81 | 1340.44 | 1292.63 | -7.05% |

完整步中各岛大小均匀，LPT 继续轮询，单阶段的小幅差异包含测量波动。256 对时加入排序后比前一阶段慢 1.72 微秒。实际游戏中的岛分布、阻尼命中率和整帧耗时仍需采样。

另用[偏载基准](../tests/bullet282/bench_islands.cpp)固定 8 条接触链，依次含 257、65、65、65、257、65、65、65 个球，共用静态平面。每次重新建岛，仅计 `solveConstraints`，预热 20 次后取五轮各 100 次求解的轮均值中位数。串行 298.05 微秒，轮询 241.35 微秒，LPT 171.74 微秒，相对轮询降低 28.84%。每次求解都检查并行与 LPT 是否按预期启用。

libdispatch、四线程 OpenMP 和 ThreadSanitizer 各通过 9 项 CTest，全关构建通过 7 项。ASan 与 UBSan 通过 `island_sort`、`motion_kernels` 和 `solve_islands` 三项测试。关闭 `BUILD_TESTING` 后，静态库未导出本轮测试的计数器、开关和排序测试入口。

## 预测接触

macOS i386 `r181048` 的 `createPredictiveContacts` 位于 `0x2d4ed8`。它先释放上一轮的预测流形，随后按刚体顺序调用 `predictIntegratedTransform`，再读取连续检测开关、阈值和形状类型。Ghidra MCP 核对 Android 2.3.1 的同名入口 `0xb02900`，函数长 1408 字节，开头 32 字节与磁盘 ELF 相同。它是 2.82 中的非虚函数，独立于运动预测的虚表槽 35。

| Android 2.3.1 指令位置 | 行为 |
|---|---|
| `0xb02944`、`0xb02958` | 从 `world+0x1ac`、`world+0x1b8` 读取旧预测流形数和数据指针，逐个释放 |
| `0xb02a5c` | 将 `body+0x110` 的命中比例重置为 1，随后筛除不活动、静态或运动学对象 |
| `0xb02a84`、`0xb02a88`、`0xb02a90` | 调用变换预测，再读取 `world+0x40` 连续检测开关和 `body+0x118` 的 CCD 阈值 |
| `0xb02ad0` 到 `0xb02adc` | 从 `body+0xc8` 取顶层形状，类型字段在 `shape+8`，类型大于 19 时跳过扫掠 |

`BULLET282_PREDICTIVE_FILTER` 是默认关闭的 2.82 本地优化。连续检测关闭、阈值平方为零或顶层形状非凸时，跳过只供扫掠使用的临时变换。保留旧流形释放和每个条目的命中比例重置。逐个刚体判断资格，实际扫掠、流形分配和回调仍在调用线程顺序执行。[测试](../tests/bullet282/predictive_contacts.cpp)在首次分配流形时为第二个高速球打开 CCD，验证两球均按序在平面上产生预测接触，下一次关闭 CCD 后流形全部释放。另有[流形池测试](../tests/bullet282/manifold_pool.cpp)覆盖两槽池的对齐、溢出、乱序释放和复用。

使用替代系统头和 Clang `aarch64-linux-android24` 编译启用该筛选的 `btDiscreteDynamicsWorld.cpp`，得到 AArch64 目标文件。缺少完整 NDK，尚未链接 Android 库或做实机验证。

### 预测接触基准

[复测命令](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/README.md#predictive-contacts)使用 Apple M4、macOS arm64、Release 标量构建，关闭全部并行开关及 Bullet 内置计时器。原版在检查凸性前就进入计时作用域，关闭计时器可避免把这部分开销计入算法收益。每组刚体共用相同形状，均为活动动态刚体。对同一预热世界交替测量两条路径，每轮调用 100 次，五轮取中位数，独立运行三次再取中位数。单位为微秒，每格为原版和开启筛选后的耗时。

| 负载 | 256 个刚体 | 2048 个刚体 | 8192 个刚体 |
|---|---:|---:|---:|
| 零阈值球体 | 3.20 / 0.27 | 26.20 / 2.92 | 109.44 / 12.09 |
| 非零阈值单子节点复合胶囊，位移超过阈值 | 3.39 / 0.34 | 28.00 / 3.37 | 115.12 / 14.19 |
| 高阈值球体，仍需预测位移 | 3.46 / 3.46 | 27.72 / 27.67 | 111.13 / 111.01 |

以上仅测 `createPredictiveContacts`，三种负载都没有实际扫掠命中。游戏中刚体数量、形状分布和阈值仍待采样。

## 变换积分

macOS i386 的 `integrateTransforms`、`proceedToTransform` 和 `setCenterOfMassTransform` 位于 `0x2d6242`、`0x2d8260` 和 `0x2d8266`。Android 的 `internalSingleStepSimulation` 在求解后于 `0xb02878` 取虚表地址点 `+0x120`，`0xb0287c` 调用。槽 36 位于 `0xfd9878`，实测指向 `0xb03e20`。该函数和 `predictUnconstraintMotion` 共用刚体数组，但活动状态筛选不同。

| 2.82 AArch64 和 Android 偏移 | 用途 |
|---|---|
| `world+0x40`、`world+0x17b` | 连续检测、推测性接触恢复开关 |
| `body+0x110` | 每个条目的 `hitFraction` 先置为 1，含睡眠和运动学对象 |
| `body+0xec`、`body+0xe0` | 跳过状态 2、5 及静态或运动学对象的变换更新 |
| `body+0x118` | CCD 运动阈值，原版平方后与本次位移平方比较 |

`proceedToTransform`（`0xb10910`）转入 `setCenterOfMassTransform`（`0xb10914`），更新本体变换、插值状态和惯量张量。`MyMotionState::setWorldTransform` 属于后续同步阶段。独立实现沿用 3.25 每组 50 项的划分。要求世界独占、列表无重复、至少 2048 个非静态列表条目。开启推测性接触恢复，或连续检测开启且任一活动动态凸体的 CCD 阈值平方非零时，在首次写入前回退整次调用。这样原版扫掠仍能看到按顺序更新的世界。Android `0xb03f70` 到 `0xb03f78` 和预测接触阶段一样只对顶层凸形状启动扫掠。非零阈值的复合形状可进入并行积分，此判断独立于 `BULLET282_PREDICTIVE_FILTER`。

[回归测试](../tests/bullet282/integrate_transforms.cpp)覆盖门槛、尾块、睡眠与运动学对象、连续检测开关、末尾刚体触发回退及高速球撞墙。实机接入仍需确认对象唯一性、实际场景的活动比例、阈值分布和工作线程的浮点环境。

### 积分基准

[基准](../tests/bullet282/bench_integration.cpp)在 Apple M4、macOS arm64、Release 标量构建和 libdispatch 上，仅计时 `integrateTransforms`。两侧均为全活动动态刚体，均开启连续检测。串行对照的首个刚体设较大的有限 CCD 阈值以触发回退，实际位移不足以触发扫掠。实验组阈值全零。预热 20 次，每轮 100 次，交替顺序运行五轮取中位数。独立运行五次后再取中位数，单位为微秒。每轮计时外核对世界变换与 `hitFraction`。

| 刚体数 | 串行对照 | 实验组 | 实验组路径 |
|---:|---:|---:|---|
| 512 | 13.24 | 13.07 | 串行 |
| 1024 | 26.17 | 26.18 | 串行 |
| 2048 | 52.79 | 38.90 | 并行 |
| 4096 | 104.74 | 60.80 | 并行 |

初测把门槛放到 512 时，512 和 1024 个刚体大多变慢。2048 个刚体的收益波动较大，4096 个刚体在本轮中位数下节约约 44 微秒。此数据仅覆盖合成场景的积分阶段，不含碰撞、求解、运动状态同步和 Lua。

## 岛求解的单入口边界

macOS i386 的 `solveConstraints`、`buildAndProcessIslands` 和 `solveGroup` 参考入口依次为 `0x2d5e20`、`0x2a8ef2` 和 `0x2d1d4c`。Android 2.3.1 的 `internalSingleStepSimulation` 在 `0xb02864` 取虚表地址点 `+0x130` 的函数，在 `0xb02868` 调用。`solveConstraints` 的约束排序、回调设置、`prepareSolve`、建岛与回调、尾批提交和 `allSolved` 顺序与 2.82 一致。

| 世界对象字段 | 2.82 AArch64 布局与 Android 字节偏移 |
|---|---|
| 排序后的约束数组，数量、容量、数据 | `+0xec`、`+0xf0`、`+0xf8` |
| 原有岛回调 | `+0x108` |
| 求解器 | `+0x110` |
| 岛管理器 | `+0x118` |
| 约束数量、数据 | `+0x124`、`+0x130` |

[调度实现](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/src/BulletDynamics/Dynamics/btParallelIslandSolver.cpp)保留 2.82 建岛过程。回调复制临时数组中的指针，沿用原版超过 `m_minimumSolverBatchSize` 才提交的规则，并保留只含刚体的尾批。每次调用最多创建四个独占的顺序冲量求解器，各自处理一组批次。建岛会改变唤醒状态，建岛后发现冲突只按原顺序回放已收集批次。

默认关闭岛并行。启用后，分发器的接触流形数低于 1024、随机求解顺序、调试绘制、自定义分配器、派生求解器或关闭拆岛时，直接走原流程。纯接触批次不足两个、运动学接触和跨岛动态引用按序回放。只读共享的静态刚体需逆质量为零。2.82 会写运动学对象的 `companionId`、速度和变换，因而暂未移植新版运动学映射。

默认有非接触约束就走原流程。另开 `BULLET282_MIXED_ISLANDS` 后，允许最多 64 个启用的原生点对点或铰链关节。派生类型、禁用关节、运动学端点或无法确认独立性的端点仍触发全局回退。按岛号顺序跳过休眠岛的关节，将活动关节数和流形数相加后按原规则提交。带关节的整批先由原求解器执行，剩余批次才进入轮询或 LPT。

单一世界函数可以承载调度。独立库还修改了分配器和求解器的全局统计，并在求解器编译单元关闭旧的全局性能分析栈。游戏侧仍需确认分配器、统计、RTTI、工作线程浮点环境和实际岛分布。仅凭字段匹配无法证明游戏自带求解器支持并发调用。

### 混合约束岛验证

[压测](../tests/bullet282/mixed_island_stress.cpp)为串行和实验求解器各建 1,304 个动态球，逐帧比较旋转基、位置、速度、激活状态、休眠计时、流形顺序、接触冲量和关节反馈。每 48 帧增删关节，让一组关节休眠再唤醒，另一组保持活动，并测试同岛多关节。每帧断言是否走并行和实际串行关节批次数。[边界测试](../tests/bullet282/solve_islands.cpp)从原始串行求解器的 `solveGroup` 调用独立统计含关节批次数，覆盖批量为 1、尾批、纯接触批次不足和 64/65 个关节。

Apple M4 上，libdispatch 和四线程 OpenMP 各通过 10 项 CTest，并分别通过 3 个固定种子各 1,024 帧的长测。全关构建通过 8 项 CTest。TSan 和 ASan/UBSan 分别通过 `mixed_islands` 短测及 `solve_islands`。全关、原六项优化、四阶段 libdispatch 和四阶段 OpenMP 的两组胶囊轨迹各 96 行，逐行一致。新增轨迹在第 9 步冲量触发关节断开，第 10 至 12 步回退，第 13 步重新启用关节。

[混合基准](../tests/bullet282/bench_islands.cpp)将关节集中在前几个批次，固定接触并逐次重建岛，仅计 `solveConstraints`。Apple M4 Release、libdispatch、关闭内置计时，预热 20 次，交替测五轮各 100 次求解，取轮均值中位数，单位为微秒。关节分散到更多批次时，可并行的工作量会减少。

| 动态球数 | 关节数 | 串行对照 | 实验组 | 实验组路径 |
|---:|---:|---:|---:|---|
| 2,048 | 1 | 270.11 | 187.91 | 1 批串行 |
| 2,048 | 16 | 285.93 | 194.65 | 1 批串行 |
| 2,048 | 64 | 356.20 | 219.69 | 2 批串行 |
| 2,048 | 65 | 370.01 | 367.77 | 全局回退 |
| 4,096 | 1 | 545.56 | 326.20 | 1 批串行 |
| 4,096 | 16 | 575.68 | 337.51 | 1 批串行 |
| 4,096 | 64 | 714.48 | 363.16 | 2 批串行 |
| 4,096 | 65 | 719.64 | 714.11 | 全局回退 |

## 岛求解基准

Apple M4、macOS arm64、AppleClang Release、标量路径、libdispatch。关闭预测并行，球体互不接触，共用静态地面且禁用休眠。空派生求解器走串行对照。预热 60 步，交替顺序测量五轮，每轮 60 步，取每步平均耗时的中位数，单位为毫秒。[基准代码](../tests/bullet282/bench_islands.cpp)和[复测命令](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/README.md)已保留。

| 球体数 | 串行求解 | 实验版求解 | 串行整步 | 实验版整步 |
|---:|---:|---:|---:|---:|
| 512 | 0.082 | 0.079 | 0.162 | 0.159 |
| 1024 | 0.163 | 0.123 | 0.323 | 0.294 |
| 2048 | 0.337 | 0.209 | 0.661 | 0.538 |
| 4096 | 0.684 | 0.398 | 1.323 | 1.051 |

初测放开门槛时，512 个球体整步从 0.155 ms 增至 0.162 ms，因而暂选 1024 个流形作为下限。表中 512 行两侧都走串行。流形数包含无有效接触点的流形，不能直接代表求解成本。此场景有大量独立岛，实机帧率收益仍待测。

## 窄相与游戏回调

早期 macOS i386 的 `dispatchAllCollisionPairs` 和 `defaultNearCallback` 分别位于 `0x29895a` 和 `0x298384`。Android 2.3.1 通过碰撞对缓存虚表 `+0x60` 遍历，随后过滤、按需创建算法并缓存。离散分支执行 `processCollision`，连续分支维护最早碰撞时间。

Ghidra MCP 中，`cBPWorld` 构造函数 `0x857764` 经 GOT `0x1017958` 设置 `gContactProcessedCallback`（`0x10927a8`）。`btPersistentManifold::refreshContactPoints` 只为仍有效的接触点调用它。构造函数根据 `cApplication::gUseThreadedPhysics` 选择回调，尚未确认实机运行时采用哪个分支。

| Ghidra 回调 | 已观察到的行为 | 接入判断 |
|---|---|---|
| `0x857c04` | 查询双方物理组件及 `HasCollisionCallback`，命中时通过 `OnPhysicsCollision`（`0x883284`）立即向 Lua 传入两个实体 ID、三个三维向量及一个整数，共 12 个参数 | 串行保留调用时机，Lua 可能修改世界 |
| `0x857b88` | 向 `0x105a370` 的共享队列追加 16 字节记录，依次为两个 32 位实体 ID 和 `cSimulation*` | 可评估在物理步调用线程顺序记录，禁止多个工作线程同时追加 |

### 物理线程生命周期

先在 macOS `r181048` 核对 `cSimulation::Update`（`0xfbd60`）、`tPhysicsJobThread::ThreadMain`（`0x1038bc`）、`cBPWorld::Update`（`0xcc370`）、`FlushContacts`（`0xc9f49`）及 `Startup`（`0x872a`）。该版本有 `-threaded_physics` 和 `MISC/use_threaded_physics` 两处配置路径。Android 2.3.1 的 `Startup`、`ParseStartupArgs` 和 ELF 字符串未发现这两项。

Android 的 `gUseThreadedPhysics` 是 `.bss` 中一个字节，ELF `0xf4cbc8`，Ghidra `0x104cbc8`，GOT `0x10158b8`。初值为零。Ghidra 对符号和 GOT 的交叉引用只找到读取和数据引用，未确认后续设置路径或实机取值。按当前静态证据，优先评估直接回调的串行路径。

1. `cSimulation` 构造（`0x87c644`）先创建 `cBPWorld`，其构造函数按开关选择全局回调。开关非零时再置 `simulation+0x2c8` 首步标志，启动 `PhysicsUpdateThread`，线程对象存于 `+0x2c0`。
2. `cSimulation::Update`（`0x87fdb8`）在线程模式且世界有效、未跳过模拟时，必要时等待前一任务，写入 `job+0xa8` 世界指针及 `job+0xa0` 缩放后的时间步。`DoWork`（`0x880ad8`）置 `+0xd1` 待完成标志并通知信号量 `+0xb0`。
3. `JobThread::Main`（`0x885ad4`）等待 `+0xb0`，虚调用 `ThreadMain`（`0x885c74`）后通知 `+0xc0`。`ThreadMain` 调用 `cBPWorld::Update`（`0x858240`）。后者在正时间步下调用世界槽 13 的 `stepSimulation`（`0xb02630`）。这是整个物理步的线程调度，尚无证据表明 Bullet 子步内部已经并行。
4. `SimPhysicsUpdate`（`0x880ce4`）在非线程模式直接调用世界更新。线程模式首次同步更新并清除首步标志。后续若第二个参数为真，会跳过本次等待与两次刷新。否则有待完成任务时通过 `WaitUntilFinished`（`0x880974`）等待 `+0xc0` 并清除标志，再依次执行 `FlushMotionStates`（`0x7e39e8`）和 `FlushContacts`（`0x8576f0`）。
5. `MyMotionState::setWorldTransform`（`0x7e6ec8`）在线程模式写入另一份 24 字节记录队列，刷新时才执行 `SetPosition`。`FlushContacts` 依次调用 `OnPhysicsCollision2`（`0x8833ac`），只向 Lua 传两个实体 ID，随后清空队列。两条碰撞回调的 Lua 参数和执行时机不同，不能互换。`~cSimulation`（`0x87cd08`）在线程模式停止并等待线程退出，再清空两个队列。

### 复合形状

macOS `cPhysicsComponent::SetCollisionObject`（`0x680a0`）和 Android `0x7e545c` 都把基础形状装进启用动态 AABB 树的 `btCompoundShape`。Android 的 Lua 入口 `SetCapsule`（`0x7e7654`）、`SetSphere`（`0x7e7604`）、`SetCylinder`（`0x7e76bc`）分别传入 1、2、3。共用分支在 `0x7e5724` 构造复合形状，在 `0x7e5734` 添加一个带垂直偏移的子形状，随后把复合形状交给刚体。此结论限于该构造路径，无法推断各形状在实机上的占比。

2.82 的复合形状碰撞会先刷新已有接触，再运行子算法，期间可能再次刷新、分配或释放子算法。当前每对一个延迟刷新槽无法保持两次刷新的时序。即使只有一个子节点也保留串行。裸形状基准不代表这条构造路径的性能。

[窄相回归](../tests/bullet282/narrowphase.cpp)使用带垂直偏移的单子节点胶囊，在缓存预热后验证匹配的观察者仍走串行，事件非空、内容、顺序和调用线程与对照一致。另用可并行的盒体场景验证观察者的分发器或回调指针不匹配时回退。

### 单子节点快速路径

本轮按普通同步回调评估。`BULLET282_SINGLE_CHILD` 默认关闭，是针对 2.82 的本地优化，独立于四个并行开关。macOS `r181048` 的 `processCollision` 和叶回调 `Process` 位于 `0x29fd24` 和 `0x2a0c62`。Android 2.3.1 对应入口在 `0xad3578` 和 `0xad4104`，Ghidra 读取的各 32 字节与磁盘 ELF 相符。Android 在 `0xad3864` 到 `0xad386c` 为树遍历申请 `0x800` 字节，要求 16 字节对齐。macOS i386 同处申请 `0x400` 字节。

在 [2.82 实现](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/src/BulletCollision/CollisionDispatch/btCompoundCompoundCollisionAlgorithm.cpp)中，两棵树的根均为叶节点时，直接执行原版 `MyIntersect` 和 `Process`。双单子节点且仅有一个已缓存子对时，用一个栈上指针暂存流形，嵌套子算法产生多个流形时由原版数组扩容。保留版本变化清理、第一次流形刷新、子形状过滤、子算法内部刷新和最后的分离回收。多节点树走原遍历。

以最小替代头和 Clang `aarch64-linux-android24` 编译该翻译单元得到 AArch64 目标文件。与 Ghidra 相符的布局包括算法子对缓存 `+0x10`、两个版本字段 `+0x44/+0x48`，复合形状树指针和版本 `+0x58/+0x60`，流形首个对象和接触数 `+0x308/+0x318`。尚未使用完整 NDK 链接，也未在游戏中替换函数。

独立库的 UBSan 检查还发现 2.82 哈希的有符号左移和流形池对齐问题。两种对缓存改用无符号左移与加法，保留有符号右移。默认流形池与溢出分配按 `alignof(btPersistentManifold)` 对齐。这些修正在基准的两组均生效，未改变类成员或虚表。

### 胶囊基准

[复测命令](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/README.md#single-child-compounds)使用 Apple M4、Release 标量构建，关闭全部并行选项。每个对象独占一个带 Y 偏移的复合胶囊。普通同步回调只计数。对同一预热世界交替执行原遍历和快速路径，五轮每轮十次，独立运行三次取各轮中位数的中位数。单位为微秒。

| 重叠对数 | 原分发 | 快速分发 | 原完整检测 | 快速完整检测 | 每步回调数 |
|---:|---:|---:|---:|---:|---:|
| 256 | 33.61 | 29.07 | 40.71 | 36.69 | 512 |
| 2048 | 271.18 | 237.23 | 340.78 | 305.08 | 4096 |
| 8192 | 1162.89 | 1001.01 | 1550.54 | 1379.97 | 16384 |

对 2048 个已预热的重叠对单独读取 Bullet 对齐分配器计数，一次分发的分配与释放各从 4096 次降到 0，回调均为 4096 次。冷缓存仍需创建子算法和流形。[回归](../tests/bullet282/single_child.cpp)比对接触顺序、寿命、子索引、位置和法线，并覆盖旋转重叠、分离回收、过滤拒绝、多节点回退及嵌套多流形扩容。完整检测包含宽相和碰撞分发，不包含脚本、物理求解或渲染。

### 窄相调度

[独立库调度](https://github.com/fesily/bullet2/blob/bullet-2.82-parallel/src/BulletCollision/CollisionDispatch/btParallelNarrowphase.cpp)保留新版每组 40 对的划分。只接受默认哈希缓存和默认分发器，按流形索引核对归属与唯一性。盒体、球体及胶囊体各自的同类碰撞通过检查后才可并行。胶囊体专用分支在访问共享 GJK 求解器前返回。连续合格区间至少有 1024 对，总数低于 4096 时仅考虑纯盒体缓存。首次分配、复合形状、通用凸体和用户过滤逻辑保留串行。

普通用户回调默认触发串行回退。对于明确只记录事件的 `gContactProcessedCallback`，可在独立库中使用 `btScopedContactObserver282` 绑定当前分发器和回调。工作线程暂存待刷新的流形，等待所有任务完成后在调用线程按原碰撞对顺序执行原版刷新逻辑，保留接触点删除、交换及回调顺序。该模式依赖对 `refreshContactPoints` 的局部修改，单独替换分发函数无法提供这一保证。原游戏两个回调都没有自动启用此模式。

## 窄相基准

[基准](../tests/bullet282/bench_narrowphase.cpp)使用 Apple M4、Release 标量构建、libdispatch，重复处理已预热的独立重叠对。`--observer` 模式的模拟回调只递增事件数。每轮 20 步，预热 20 步后交替执行五轮，独立重复三次。下表取三次中位数，单位为毫秒。完整检测包含宽相更新，不包含物理求解和游戏逻辑。

| 形状与对数 | 串行分发 | 实验分发 | 串行完整检测 | 实验完整检测 |
|---|---:|---:|---:|---:|
| 盒体 2048 | 0.373 | 0.174 | 0.420 | 0.235 |
| 盒体 8192 | 1.497 | 0.784 | 1.732 | 1.066 |
| 球体 8192 | 0.414 | 0.390 | 0.709 | 0.726 |
| 胶囊体 8192 | 0.480 | 0.395 | 0.731 | 0.667 |

盒体收益最明显。球体分发耗时下降，但完整检测略慢，尚无稳定收益。实际评估需要统计游戏中的形状组合、缓存命中、连续合格区间长度和回调分支，特别是复合形状占比。
