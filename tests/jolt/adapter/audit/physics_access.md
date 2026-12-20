# DST 物理访问审计：从只读观察到接管

2026-12-18。范围：仓库已有 Android 2.3.1 分析、托管夹具记录、本地 Bullet 2.82 和独立 Jolt 原型。未启动游戏、未做新二进制分析或运行验证。行号相对仓库根目录，按本次工作树；Android 槽号不外推到桌面版。

**结论：可用现有 Bullet 外层步和预测探针设计只读 shadow；没有证据批准 replace。** 外层步能观察调用，不能覆盖步间查询、内联写入和求解前 Lua 副作用。`docs/bullet-jolt-compat-design.md:15-19` 的 `jolt` 即下文 replace；`tests/android/bullet/README.md:213` 的 `stock` 已是全量替换的 Bullet 对照，不是原游戏，也不是 Jolt。独立原型明确不含游戏查询桥、插值、Lua 参数和 Android shadow（`tests/jolt/README.md:396-398`）。

## 可用接点

| 接点 | 已有证据 | 可用范围与限制 |
|---|---|---|
| `cBPWorld::Update` → 世界槽 13 `stepSimulation` | `docs/bullet282-android-2.3.1.md:496-500`；`tests/android/bullet/bullet_full_replace.cc:683-716`、`tests/android/bullet/bullet_full_replace.cc:985-1008` | 正时间步走此路径。前者是设计候选，后者已有包围原调用的探针，可记录世界、入参、返回值及实际阶段次数。不能由此推出每个游戏 tick 都进入或调用线程必为 Lua 线程。 |
| `predictUnconstraintMotion`、碰撞、积分、岛、求解 | `tests/android/bullet/bullet_full_replace.cc:719-744`、`tests/android/bullet/bullet_full_replace.cc:988-999` | 可区分实际子步与外层步，预测入口可取阻尼与求解前状态；已在 preTick 之后，不是纯外部命令入口。替换后若跳过预测，原探针计数不再代表 Jolt 更新数。 |
| `synchronizeMotionStates` / `MyMotionState` | `tests/android/bullet/dst_motion.patch:23-33`；`tests/android/bullet/README.md:257-262` | 夹具限目标世界、测量线程和已核对的 setter，每次同步内按序刷新，未知实现先刷新再原调。可参考位置提交；刷新条数不是 `SetPosition` 调用探针，不证明跨子步折叠安全。 |
| processed → Lua | `tests/android/bullet/run.py:436`、`tests/android/bullet/run.py:553`；`tests/android/bullet/README.md:181-193` | 现有正控可区分物理 processed 与同步 Lua 调用。普通抽样 240855 次无匹配，注册正控后 40443 次中 3650 次匹配。只覆盖 1/17 抽样子步的串行同步路径，不证明其他场景无订阅。 |

## 查询与直接访问

以下是 **Bullet 可达接口**，不是已证实的 Android DST 调用清单。未见逐调用方、线程、相对步进阶段或返回值消费记录。设计要求查询同源（`docs/bullet-jolt-compat-design.md:129`），不能用“未采到”代替“不使用”。

| 访问 | 源码依据 | 接管风险与判据 |
|---|---|---|
| 射线、凸体扫掠 | `3rd/bullet282/src/BulletCollision/CollisionDispatch/btCollisionWorld.h:443-467`；`3rd/bullet282/src/BulletCollision/CollisionDispatch/btCollisionWorld.cpp:935-943`、`3rd/bullet282/src/BulletCollision/CollisionDispatch/btCollisionWorld.cpp:1013-1043` | `rayTest` 虚调用，`convexSweepTest` 非虚，另有静态单体入口。两种世界查询都走宽相；只换步进槽或写回坐标不能保证代理最新。核对最近/全部/提前终止、对象身份、命中比例、点、法线和自定义过滤。 |
| 接触、AABB、指定对象对 | `3rd/bullet282/src/BulletCollision/CollisionDispatch/btCollisionWorld.h:426-457`；`3rd/bullet282/src/BulletCollision/CollisionDispatch/btCollisionWorld.cpp:1179-1205` | 两个接触接口均非虚。`contactTest` 以 AABB 找候选；`contactPairTest` 直接构造包装并调用分发器算法。拦截宽相仍会漏指定对，步末事件也不能回答即时查询。 |
| 对象、代理、流形 | `3rd/bullet282/src/BulletCollision/CollisionDispatch/btCollisionObject.h:303-325`；`3rd/bullet282/src/BulletDynamics/Dynamics/btRigidBody.h:364-375`；`tests/jolt/tools/capture.hpp:95-114` | 变换可取可写引用，速度可内联写，代理可直接取。夹具读流形不等于游戏读流形。若游戏遍历旧 pair cache、ghost 重叠或流形且无等价视图，禁止 replace。 |
| 游戏侧坐标与命令 | `tests/jolt/tools/capture_drops.py:38-39`；`docs/lag-compensation.md:16-22` | 夹具明确发出 `Teleport`、`SetVel`，没有证明底层写入路径。桌面 `FindEntities` 记录指向实体空间哈希与坐标缓存，不能算作 Android Bullet 射线证据；仅更新刚体也未证明实体查询可见。 |

**P0 同步边界。** 按 `docs/bullet-jolt-compat-design.md:96-107` 保留必要的真实对象，不占用 `userPointer`；按世界维护带代次映射，先失效再释放。子步前对比上次写回与当前变换、速度、力矩和力、激活、形状版本及过滤；区分运动学目标和动态体输出。仅扫子步仍漏“传送后、下次步进前立即查询”：查询前也须同步增删、传送、形状及 mask，验证新址命中、旧址不命中、同址重建不返回旧对象。未核实的直读路径不能回落到过期 Bullet 世界。

## 回调与子步

**P0 回调时机。** `docs/bullet282-android-2.3.1.md:483-500` 记录构造时按开关选择全局 `gContactProcessedCallback`，有效点刷新时触发。直接路径检查 `HasCollisionCallback`，即时传两个 ID、三个三维向量和一个整数给 `OnPhysicsCollision`。线程路径排队，在等待后先刷位置再刷接触，`OnPhysicsCollision2` 仅收两个 ID；首步同步，后续存在跳过等待和刷新的分支，析构须停线程并清队列。开关静态初值和同步正控都不足以证明所有世界始终走同一分支。

`docs/bullet-jolt-compat-design.md:9`、`docs/bullet-jolt-compat-design.md:149-154` 的步末通知是新契约。直接路径可能在求解前改速度、施力、删除对象或查询；延至步末将改变本子步或下一子步可见状态。原型按句柄排序、取中点和 B→A 法线（`tests/jolt/README.md:384-390`），不能认定双点复用中点、寿命填零、持续接触次数或传感器通知兼容。需比较订阅双方、参数、次数、顺序及副作用；未知则保留 Bullet。工作线程只采值，Lua 所在线程单路派发，逐条校验代次，拒绝递归，失败不重放已消费事件。

**P0 保留外层语义。** 下表行号均指 `3rd/bullet282/src/BulletDynamics/Dynamics/btDiscreteDynamicsWorld.cpp`。

| 行号 | Bullet 顺序 | 适配判据 |
|---|---|---|
| 430-462、471-500 | 固定步先扣全部请求时间再截断执行；`maxSubSteps=0` 用 `btFuzzyZero` 判零，否则执行一次。返回请求数。 | 三步限二返回 3、实际 2、同步 2，截掉的一步不积欠；零步同步 1、清力、无旧事件。勿叠加原型的 double 累积器和 `1e-12` 判零（`tests/jolt/src/driver.cpp:153-168`）。 |
| 475-486、503-550 | 有步时按实际总时长保存运动学状态、施重力一次；每步 preTick → 预测 → 预测接触 → 离散碰撞 → 岛/求解 → 积分 → actions → 激活 → postTick → 同步。 | 不能只换求解器或重复积分。若沿用含重力合力，关闭后端重力，每步重设力和力矩，冲量与阻尼只计一次。写回须在依赖结果的 actions/postTick 前；游戏是否注册 tick、actions、约束或依赖 CCD 尚未证实。 |
| 382-425、483-500 | 插值使用局部时间、延迟设置或命中比例；同步范围有全量和活跃分支，外层最后清力。 | 同步次数不等于 setter 次数。逐项核对零步传送、刚休眠、多步中间位置及通知顺序。若采用新步末契约，清力后才派发，防止清掉留给下一步的力；不能声称与同步回调等价。 |

原型一次提交整组命令和实际子步数，消费模式先提交位置再提交接触（`tests/jolt/src/driver.cpp:262-302`）。这不覆盖游戏每子步重读、插值和中间通知；设计中的逐步写回与一次外层提交需分开验收（`docs/bullet-jolt-compat-design.md:111-127`）。

## 分阶段决策

1. **P0，shadow 隔离。** Bullet 独占模拟、查询、游戏写回及真实回调。Jolt 只取副本，不动游戏队列、全局回调或实体；失败只停影子。按世界核对模块加载、真实步、Jolt 更新、非空差分四项，并对照关闭 shadow 时的状态与事件，要求 Jolt 游戏派发为零。未见这组联机验证结果（`docs/bullet-jolt-compat-design.md:181-192`）。
2. **P0，replace 准入。** 上述查询、直接访问、回调及子步条件逐项确认，另核对目标 ABI、世界销毁与在途任务。创建前不支持则留在 Bullet；部分推进后出错、漏事件或发现未支持访问则停实验，保留输入并从可信状态重建，禁止原地补跑 Bullet。回调删除并复用地址、销毁后零派发是必测项（`docs/bullet-jolt-compat-design.md:174-180`、`docs/bullet-jolt-compat-design.md:192`）。
3. **P1，差分可信度。** 分开做同初态单步和仅外部命令驱动的连续回放。快照每 60 次预测采一次，排除静态网格；无网格接触不等于射线不会命中。连续记录用代理 ID 推断边界差，漏同值写、力和中间脚本，不能把 Bullet 求解输出逐步灌回掩盖漂移（`tests/jolt/README.md:259-277`、`tests/jolt/README.md:311-328`）。已有 1060 小胶囊 Driven1 到达步误差为零，但最低高度绝对差 p95 为 0.14859；到达仅是高度阈值，不是碰撞事件（`tests/jolt/results/trace/REPORT.md:24-34`）。报告首次分歧、漏碰/多碰、重复玩法效果与休眠差异。
4. **P2，性能决策。** 语义通过后才比较含扫描、查询维护、插值、真实位置与 Lua 消费的端到端耗时。`step_us_per_substep` 已含外层开销，位置同步不可重复相加（`tests/android/bullet/README.md:105`、`tests/android/bullet/README.md:257`）；设计阈值不是结果（`docs/bullet-jolt-compat-design.md:162-166`）。
