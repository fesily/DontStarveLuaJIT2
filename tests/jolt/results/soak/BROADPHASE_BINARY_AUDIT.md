# DST Android 2.3.1 Bullet 宽相二进制审计

2026-12-19。只读静态调查，未启动游戏，未修改二进制、Ghidra 项目、源码或夹具；
本文件是唯一新增产物。

## 结论

- 在本次审计的 Android DST 2.3.1 原始游戏 ELF 中，**未发现游戏逻辑主动读取
  Bullet 宽相树、代理内联 AABB、碰撞对缓存数组或调用世界/DBVT 查询接口**。
  `TheSim:FindEntities` 走独立的 `cSpatialHash<cEntity>`，不是 Bullet DBVT。
- 但 Jolt 接管后并非“树读取为零”。只要保留默认 `btDbvtBroadphase` 代理维护，
  `createProxy` 会在 `m_deferedcollide == 0` 时立即分别对动态树和固定树调用
  `btDbvt::collideTV`；`setAabb` 在有效移动分支也会对两棵树调用
  `btDbvt::collideTTpersistentStack`。这两个内部读取没有被
  `QUERY_AUDIT.md` 的独立 DBVT `rayTest` / `aabbTest` / `getAabb` 计数器覆盖。
- `QUERY_AUDIT` 的测量窗口内，目标世界实际执行了 2568 次 `createProxy`；每个
  `createProxy` 执行两个 `collideTV` 调用点，因此合计执行 5136 次 `collideTV`
  调用（根节点为空时函数立即返回）。
  `setAabb` 有 1416965 次调用，但现有探针未统计其中 `docollide` 为真的次数及
  其内部 `collideTTpersistentStack`。
- **判定：游戏逻辑侧没有发现必须逐子步刷新树的消费者，足以在严格限定条件下做一次
  “试停”实验；但对“只停 `updateSingleAabb` 和 `calculateOverlappingPairs`，
  其他代理维护原样保留”并不充分干净。** 若要让树在实验期间真正不再被当作有效
  空间索引，还需同时抑制 `createProxy` 的立即 `collideTV`（例如在目标世界设置
  `m_deferedcollide=1` 且确保不调用 `calculateOverlappingPairs`），否则碰撞对缓存
  会继续用旧树生成并积累无效对。
- `btDbvt::insert` / `remove` 在增删代理时仍会沿树结构读写节点；这是保留 DBVT
  代理的生命周期维护，不是游戏查询。若实验要求连这类树结构读取也清零，就不能保留
  DBVT 作为代理容器，只能换成空树或无空间索引对象。

## 样本与地址口径

`builds/query-smoke-20261219-a/summary.json` 中的样本身份与本次核对的 APK 成员一致，
样本可用，无身份缺口。

| 项目 | 值 |
|---|---|
| APK | `builds/query-smoke-20261219-a/android/data/app/~~m4c4pk0Zx9AbC1dEfGhIjw==/com.playdigious.dst-Qm4c4pk0Zx9AbC1dEfGh8Q==/base.apk` |
| APK SHA-256 | `ef07f3211f74145e291475717b5b80e56750b99aca0a53d9e047a8fbc7751aa0` |
| `summary.json:apk_sha256` | 同上 |
| APK 内 `lib/arm64-v8a/libDontStarve.so` SHA-256 | `72d5ef2ef13b5db14041f897858762f9d7e4d1c89c144e94fd370c3a3f71f478` |
| 该 ELF 大小 | 17500416 字节 |
| `summary.json:game_elf_sha256` | 同上 |
| `summary.json:module_sha256` | `bfc44bfc57db0b65dc21e47907743fe5664df671765a9e44038b41fc66afc799` |
| `summary.json:host_sha256` | `d126f23e334d07851487c07166d4089b50a86542b0d54ebf422422bc0e458fa1` |
| 测量状态 | `validated_measurement` / `validated_windows` / `inputs_unchanged` / `host_mapped` 均为真 |

地址约定：

- 下表“ELF”是 `libDontStarve.so` 的 `st_value` / 链接地址，也是 ELF 引用地址。
- `docs/bullet282-android-2.3.1.md:72` 记录的 Ghidra 程序来自另一份磁盘样本
  SHA-256 `b02c18ce0825712da334f68779bef6d0981e69fc913c96c1413a454dfdc08a6c`；
  该 Ghidra 程序的地址等于 ELF 地址加 `0x100000`。本文只在明确写“Ghidra”时使用
  这个偏移。
- 为避免把历史 Ghidra 程序当成测量样本，本次在 APK 内 ELF 上直接解析 `.dynsym`、
  `.rela.dyn`、`.rela.plt`，并按字节比较历史 Ghidra 函数体。

函数体核对结果：

- 58 个选中 Bullet 导出符号项中，45 个在历史 Ghidra 函数长度内逐字节一致，包括
  `btCollisionWorld::rayTest`、`convexSweepTest`、`contactTest`、`contactPairTest`、
  `updateAabbs`、`updateSingleAabb`、`btDbvtBroadphase::rayTest`、`aabbTest`、
  `getAabb`、`setAabb`、`createProxy`、`calculateOverlappingPairs`、`collide` 等。
  其余 13 个的主路径也与历史前缀逐字节一致，只是在 `st_size` 尾部多出异常清理块
  （例如 `__stack_chk_fail`、析构和 `_Unwind_Resume` 分支），没有改变正常路径。
- 游戏侧同样核对：`FindEntities` 的主 704 字节、`Query_Dynamic` 208 字节、
  `Query_Static` 200 字节、`cSpatialHash<...>::ApplyPred` 的 632 字节、
  `cBPWorld::Update` 128 字节、`cBPWorld` 构造主 876 字节、
  `cPhysicsComponent::AddRigidBody` / `RemoveRigidBody` / `GeoProbe`、
  `MapGenSim::Update` / `ExitPhysics`、`SimPhysicsUpdate` 与实际测量 ELF 一致；
  目标符号更长时，多出的部分也是异常清理尾。

源字段与对应当前 ELF 地址：

| 用途 | 布局/偏移 | 目标 ELF 依据 |
|---|---|---|
| `btCollisionWorld` 的宽相指针 | `world+0x60` | `btCollisionWorld::rayTest` / `contactTest` / `updateSingleAabb` |
| 游戏世界指针 | `cBPWorld+0x30`；`MapGenSim+0x20`；`TileCollisionMesh+0x8` | 各构造函数与 `Update` |
| DBVT 动态/固定树 | `broadphase+0x8` / `broadphase+0x68` | `btDbvtBroadphase::rayTest`、`aabbTest`、`getBroadphaseAabb` |
| DBVT 延迟开关 | `broadphase+0x11d` | 构造初始化为 0；`createProxy`、`setAabb`、`collide` 读取 |
| 宽相代理 `m_uniqueId` | `proxy+0x18` | `btHashedOverlappingPairCache::findPair`、`internalAddPair` |
| 宽相代理内联 AABB | 最小点 `proxy+0x1c`，最大点 `proxy+0x2c` | `btDbvtBroadphase::getAabb`、`setAabb` |
| 代理叶、阶段和链 | `leaf=+0x40`、`stage=+0x58`、`links=+0x48/+0x50` | `btDbvtBroadphase::setAabb`、`destroyProxy` |
| `btCollisionObject` 的代理指针 | `object+0xc0` | `btCollisionWorld::addCollisionObject` / `removeCollisionObject` |
| DBVT 缓存指针 | `broadphase+0xe0` | `btDbvtBroadphase::destroyProxy`、`performDeferredRemoval` |

## 运行时证据及其边界

用 `tests/jolt/tools/query_counts.py` 重新读取
`builds/query-smoke-20261219-a`，结果与 `QUERY_AUDIT.md` 一致：

| 入口 | JCTX 3 步外 | JCTX 3 步内 | JCTX 1 步内 |
|---|---:|---:|---:|
| 世界 `rayTest` / `convexSweepTest` / `contactTest` / `contactPairTest` | 0 | 0 | 0 |
| DBVT `rayTest` / `aabbTest` / `getAabb` / `setAabbForceUpdate` | 0 | 0 | 0 |
| 世界 `updateAabbs` / `performDiscreteCollisionDetection` 原实现 | 0 | 0 | 0 |
| 世界 `updateSingleAabb` | 0 | 1416965 | 0 |
| DBVT `setAabb` | 0 | 1416965 | 0 |
| DBVT `calculateOverlappingPairs` | 0 | 1200 | 1200 |
| 世界 `addCollisionObject` / DBVT `createProxy`（各） | 2568 | 0 | 0 |
| 世界 `removeCollisionObject` / DBVT `destroyProxy`（各） | 2569 | 0 | 0 |
| DBVT `getOverlappingPairCache` | 2569 | 0 | 0 |
| hashed cache `processAllOverlappingPairs` | 5138 | 0 | 0 |
| hashed cache `findPair` | 0 | 0 | 0 |

同一两窗的 Lua `TheSim:FindEntities` 调用分别为 60768、64364 次，返回条目分别为
2576917、2291090 个，合计 4868007 个（未去重）；JCTX 3 的
`world_ccd_bodies` 两窗均为 0。

运行时限制：

1. `query_names.inc` 的 20 项不含 `btDbvt::collideTV` 和
   `btDbvt::collideTTpersistentStack`。因此上表中的 DBVT 查询零值不能覆盖
   `createProxy` / `setAabb` 内部的树遍历。
2. `queries.hpp:46-56` 的每窗后正控由夹具直接调用一次
   `world->rayTest` 和 `world->getBroadphase()->aabbTest`；它不是游戏逻辑，
   但证明这些插桩入口可命中。
3. JCTX 1 同期有 1200 次 `calculateOverlappingPairs`，其余入口为零；
   JCTX 2 在首窗前已销毁。`summary.json` 只标明 JCTX 3 是目标世界，不能据此
   推断其他上下文由哪段游戏代码创建。
4. `QUERY_AUDIT` 的零命中只能证明该场景、该模块重编路径没有调用这些入口，
   不能证明原始 ELF 中不存在内联读取、其他实现或未加载模块的消费者。

## 带符号 macOS 参考

先用带符号的 macOS DST/DS 程序定位语义，再对照目标 ELF：

| 语义 | macOS DST i386 r181048 | macOS DS x64 r578406 | Android 2.3.1 测量 ELF | 结论 |
|---|---:|---:|---:|---|
| `SimLuaProxy::FindEntities` | `0x000ee500` | `0x100198fc6` | `0x007988d0` | 均调用 `cEntityManager::Query*` |
| `cEntityManager::Query` / `Query_Dynamic` | `0x000d5052` | `0x100187ada` | `0x007645dc` | 进入 `cSpatialHash<cEntity>::ApplyPred` |
| `cSpatialHash<...>::ApplyPred` | `0x00340770` | `0x100187bbc` | `0x0076484c` / `0x00764cbc` | 遍历实体空间桶，不调用 Bullet |
| `cBPWorld` 构造 | `0x000c9fb2` | `0x10017fd18` | `0x00757764` | 创建哈希对缓存、DBVT 和 Bullet 世界 |
| `cBPWorld::Update` | `0x000cc370` | n/a | `0x00758240` | 只经世界虚表调用 `stepSimulation` |
| `btDbvtBroadphase::rayTest` / `aabbTest` | `0x0028cf92` / `0x0028d068` | n/a | `0x009c6a98` / `0x009c6f24` | 查询入口由世界查询或夹具正控使用 |
| `btDbvtBroadphase::setAabb` / `calculateOverlappingPairs` | `0x0028d0e8` / `0x0028d498` | n/a | `0x009c6fa8` / `0x009c7760` | 维护入口；`setAabb` 内有树碰撞查询 |
| `btCollisionWorld::rayTest` / `convexSweepTest` / `contactTest` | `0x0029ae9a` / `0x0029af1e` / `0x0029b12a` | n/a | `0x00a07038` / `0x00a071c8` / `0x00a0749c` | 世界查询入口，不是游戏调用 |

r181048 的 `FindEntities` 调用 `cEntityManager::Query` 后对结果排序；DS r578406
同样从 `FindEntities` 进入 `Query` 再到 `cSpatialHash<cEntity>::ApplyPred`。
Android 的 `FindEntities_Registered`（ELF `0x007986d8`）则进入 `Query_Static`
（ELF `0x00764bf4`）与 `ApplyPred<QueryPred_Static>`（ELF `0x00764cbc`）。
三个版本都没有把 `FindEntities` 接到 Bullet 宽相。
DS 列中的 `n/a` 表示本轮只在该参考中定位了 `FindEntities` / `Query` /
`ApplyPred` 和 `cBPWorld` 构造，未取得该行函数的 DS 地址，不表示符号不存在。

## Android 2.3.1 静态证据

### 1. `FindEntities` 调用链

测量 ELF 中的直接调用点：

- `SimLuaProxy::FindEntities`：ELF `0x007988d0`，主循环前在 `0x00798a78`
  调用 PLT `0x00e920c0`。PLT 重定位名称为
  `cEntityManager::Query_Dynamic(...)`（实现 ELF `0x007645dc`）。
- `cEntityManager::Query_Dynamic`：ELF `0x007645dc`，调用
  `QueryPred_Dynamic` 构造、`cSpatialHash<cEntity>::ApplyPred<QueryPred_Dynamic>`
  （ELF `0x0076484c`）和 `std::__sort`。
- `ApplyPred<QueryPred_Dynamic>` 只访问 `cEntityManager+0x1b0` 指向的空间哈希，
  按格网桶执行 `QueryPred_Dynamic::operator()`（ELF `0x0076ace8`），并只调用
  向量、内存和排序相关函数。其反编译/调用图没有 `bt*` 目标。
- `FindEntities_Registered`：ELF `0x007986d8`，在 `0x007987ac` 经 PLT
  `0x00e978f0` 调用 `Query_Static`（ELF `0x00764bf4`），随后进入
  `ApplyPred<QueryPred_Static>`（ELF `0x00764cbc`）与
  `QueryPred_Static::operator()`（ELF `0x0076aee4`）。

因此，`FindEntities` 的返回结果来自实体空间哈希的桶遍历和过滤，不依赖
`btDbvtBroadphase` 的动态/固定树、代理 AABB 或碰撞对缓存。上述 `ApplyPred`
和两个谓词的测量 ELF 主函数体均与历史 Ghidra 字节一致。

其他看似“射线/碰撞”的游戏入口也已分类：

- `cSpatialHash<cEntity>::ApplyPred<sRayCastPred>` 的 ELF
  `0x00763980`、`0x00763c24` 使用实体空间哈希；`cEntity::RayTest`
  （ELF `0x00759dc4`）只把请求转给实体组件的虚表槽，不调用 Bullet。
- `cEntityManager::QueryPhysics`（ELF `0x00765d6c`）调用
  `cSpatialHash<cEntity>::ApplyPred<PhysicsPred>`；`cPhysicsWakerComponent`
  的唤醒查询也走这个实体空间哈希。
- `cPhysicsComponent::GeoProbe`（ELF `0x006e4c38`）的实际指令是
  `mov w0, wzr; ret`，恒返回 false；`PhysicsLuaProxy::GeoProbe`
  （ELF `0x006e7908`）只向 Lua 压入 false。
- Lua 的 `PhysicsLuaProxy::CollidesWith`（ELF `0x006e7eb4`）不是碰撞查询：
  它读取 `cPhysicsComponent+0xac` 的碰撞掩码，经 `SetCollisionMask`
  修改组件字段，并在对象已在世界时移除再重新加入刚体。
- `cSimulation::GetGroundPoint`（ELF `0x00782cb0`）是相机射线与平面的
  `IntersectionTests::RayPlaneIntersection` 计算，不调用 Bullet。
- `MapGenSim` 的地图生成世界在 `InitPhysics`（ELF `0x006c4b24`）另行创建
  `btDbvtBroadphase` 和 `btDiscreteDynamicsWorld`；其 `Update`
  （ELF `0x006c541c`）只调用世界 `stepSimulation` 与 `debugDrawWorld`，
  `ExitPhysics`（ELF `0x006c52bc`）读取世界碰撞对象数组后逐个
  `removeCollisionObject`。这不是宽相树查询，但属于独立世界，实验范围不能
  无意中扩到这个上下文。
- 对 136 个 `cSimulation` 成员反编译过滤，读取 `simulation+0x258` 的
  `cBPWorld` 指针的只有构造、`Update`、析构和 `SimPhysicsUpdate`；构造/析构
  管理生命周期，`Update` 调度物理线程，`SimPhysicsUpdate`（ELF `0x00780ce4`）
  调用 `cBPWorld::Update`，均未进入宽相查询。

### 2. 虚表槽和游戏侧调用

测量 ELF 的 `.rela.dyn` 重建出的关键虚表如下（ELF 地址；对象 `vptr` 指向
虚表符号加 `0x10`）：

| 虚表符号（ELF） | 对象 vptr 相对槽 | 方法 |
|---|---:|---|
| `btDbvtBroadphase` `0x00ed66f8` | `+0x28` | `getAabb` |
| | `+0x30` | `rayTest` |
| | `+0x38` | `aabbTest` |
| | `+0x40` | `calculateOverlappingPairs` |
| | `+0x48` / `+0x50` | `getOverlappingPairCache` 非 const / const |
| | `+0x58` | `getBroadphaseAabb` |
| `btCollisionWorld` `0x00ed99b0` | `+0x10` | `updateAabbs` |
| | `+0x40` | `rayTest` |
| | `+0x48` / `+0x50` | `addCollisionObject` / `removeCollisionObject` |
| | `+0x58` | `performDiscreteCollisionDetection` |
| `btDiscreteDynamicsWorld` `0x00ed9748` | `+0x30` | `debugDrawWorld` |
| | `+0x50` | `removeCollisionObject`（覆盖） |
| | `+0x68` | `stepSimulation` |
| | `+0x70` / `+0x78` | `addConstraint` / `removeConstraint` |
| | `+0x90` | `setGravity` |
| | `+0xa8` / `+0xb0` / `+0xb8` | `addRigidBody(RigidBody*)` / `addRigidBody(*,short,short)` / `removeRigidBody` |
| `btHashedOverlappingPairCache` `0x00ed6930` | `+0x38` | `getOverlappingPairArray` |
| | `+0x48` | `getNumOverlappingPairs` |
| | `+0x50` | `cleanProxyFromPairs` |
| | `+0x60` | `processAllOverlappingPairs` |
| | `+0x68` | `findPair` |

所有能接触到游戏世界的类已逐个核对：

- `cBPWorld` 的 `Update`（ELF `0x00758240`）只以 `world vptr+0x68`
  调用 `stepSimulation`；构造（ELF `0x00757764`）调用 `setGravity` 和
  `addRigidBody(..., short, short)`；析构只做删除。
- `cPhysicsComponent::AddRigidBody`（ELF `0x006e42cc`）调用
  `world vptr+0xb0`；`RemoveRigidBody`（ELF `0x006e3d6c`）调用
  `world vptr+0xb8`；约束路径只调用 `world vptr+0x70/+0x78`。
  `SetCollisionMask`（ELF `0x006e59e8`）和 `SetCollisionGroup`
  （ELF `0x006e5c44`）修改自身字段后，先移除再重新加入刚体，没有读代理 AABB。
- `WorldCollisionMesh::TileCollisionMesh::GenerateRegionCollisionBody`
  （ELF `0x0076c6d8`）和 `ClearRegionData`（ELF `0x0076bf80`）只通过
  `world+0x8` 的虚表调用 add/remove rigid body，不读取宽相代理。
- 除构造/析构创建和销毁对象外，`MapGenSim` 的成员只使用上述
  `stepSimulation`、`debugDrawWorld`、`addRigidBody`、`removeCollisionObject`、
  `addConstraint`；`ExitPhysics` 读取世界碰撞对象数组并销毁世界/宽相/分配器对象。
- 未发现游戏代码在 `btCollisionWorld` 对象上使用 `vptr+0x40`
  （`rayTest`），也未发现游戏通过 `world+0x60` 取宽相后使用
  `getAabb` / `rayTest` / `aabbTest` 槽。`btCollisionWorld` 的 `contactTest`、
  `contactPairTest` 和 `convexSweepTest` 是非虚函数，它们的直接调用扫描也为零。

### 3. 直接调用和交叉引用扫描

对测量 ELF 的完整 `.text`（`0x00606000` 到 `0x00e8a6ec`，8931052 字节）
解析了 30606 个非空 `.dynsym` 条目、12144 个 `.rela.plt` 重定位项和
12145 个 PLT 桩，按 AArch64 的 B/BL 编码检查所有直接分支，并把 PLT 重定位
回真实符号。选定
141 个 `btDbvt`、`btDbvtBroadphase`、`btCollisionWorld`、
`btHashedOverlappingPairCache` 及宽相回调/枚举目标地址（真实入口及对应 PLT
桩）后：

- 非 Bullet 函数对这些目标只有 3 个直接调用，全部是构造：
  `MapGenSim::InitPhysics` → `btDbvtBroadphase` 构造（ELF `0x006c4c68`
  → PLT `0x00e92630`）；`cBPWorld` 构造 → `btHashedOverlappingPairCache`
  构造（ELF `0x007577ac` → PLT `0x00e970b0`）及
  `btDbvtBroadphase` 构造（ELF `0x007577c4` → PLT `0x00e92630`）。
- 直接进入世界/DBVT/对缓存查询目标的 8 个站点全部位于 Bullet 实现内部，关键
  路径包括 `createPredictiveContacts` → `convexSweepTest`（ELF `0x00a02c04`
  → PLT `0x00ea4f90`）、`integrateTransforms` → `convexSweepTest`
  （ELF `0x00a040a0`）、`updateAabbs` → `updateSingleAabb`
  （ELF `0x00a05858`）以及 `calculateOverlappingPairs` → `collide` /
  `performDeferredRemoval`（ELF `0x009c7774` / `0x009c7788`）。

Ghidra 的历史程序在查询入口上的 xref 也落入这些非游戏类别：

- `btCollisionWorld::rayTest`（Ghidra `0x00b07038`）的直接 xref 只有
  `btCollisionWorld` / `btDiscreteDynamicsWorld` 虚表、`.eh_frame_hdr`、
  `.eh_frame` 和 PLT/GOT，没有游戏直接 xref 调用者；`convexSweepTest`
  （Ghidra `0x00b071c8`）只有 PLT/GOT、异常展开表和 Bullet 内部调用；
  `contactTest`（`0x00b0749c`）和 `contactPairTest`（`0x00b07540`）只有
  PLT/GOT 与异常展开表。
- `btDbvtBroadphase::rayTest`（Ghidra `0x00ac6a98`）只有虚表项
  `0x00fd6738`（ELF `0x00ed6738`）和 PLT/GOT/异常表；
  `aabbTest`（`0x00ac6f24`）的额外数据引用仅落在 `.gcc_except_table`
  （Ghidra `0x004b4225`，ELF `0x003b4225`）和虚表 `0x00fd6740`；
  `getAabb`（`0x00ac6a84`）只对应虚表/PLT/异常表；
  `findPair`（`0x00acafb8`）外部数据引用也只落在虚表
  `0x00fd69a8`、PLT/GOT 和 `.gcc_except_table`。

这些异常表、PLT/GOT 和虚表项不是游戏调用者。相对地，虚表槽分析已覆盖
通过 `blr` 的宽相调用；没有把“没有直接 xref”当作不存在的证明。

### 4. 树、代理 AABB 和对缓存的内部读取

必须区分以下四类访问：

1. **游戏查询消费**：未发现。
2. **身份/过滤字段访问**：在所查游戏物理路径中，`btCollisionObject+0xc0` 只作
   刚体是否装有代理的空指针判断；`cPhysicsComponent` 的 `SetCollisionMask` /
   `SetCollisionGroup` 只读写组件的 `+0xac` / `+0xb0` 字段，然后通过移除/重建
   代理应用变化。
   在代理内，`m_uniqueId`（`+0x18`）由 Bullet 哈希缓存用于配对与排序，
   代理内联 AABB（`+0x1c/+0x2c`）由 `getAabb`/`setAabb` 维护。
   Jolt 适配器的 `live.hpp:330-332`、`replace_live.hpp:81,174,282-308`
   也读取 `m_uniqueId`/过滤字段作句柄身份映射和诊断，这些是适配器自身的
   身份访问，不是游戏读取树。
3. **增删代理和 Bullet 维护**：
   - `btCollisionWorld::addCollisionObject`（ELF `0x00a053a8`）调用
     `btDbvtBroadphase::createProxy`（宽相 `vptr+0x10`），返回的代理写回
     `collisionObject+0xc0`。
   - `btCollisionWorld::removeCollisionObject`（ELF `0x00a05938`）先取
     `getOverlappingPairCache`（宽相 `vptr+0x48`）调用
     `cleanProxyFromPairs`，再调用 `destroyProxy`（宽相 `vptr+0x18`）。
     `cleanProxyFromPairs` 与 `removeOverlappingPairsContainingProxy` 各扫描
     一次全部碰撞对，解释了 5138 = 2 × 2569 的 `processAllOverlappingPairs`
     计数；它不是游戏遍历碰撞对。
   - `destroyProxy`（ELF `0x009c69e4`）从 `broadphase+0xe0` 取缓存，
     按代理的 `leaf` / `stage` 删除树节点并移除关联对，最后释放代理。
4. **Jolt 接管后仍会发生的内部空间查询**：
   - 构造把 `m_deferedcollide` 初始化为 0（目标 `broadphase+0x11d`）。
   - `btDbvtBroadphase::createProxy`（ELF `0x009c65a4`）先
     `btDbvt::insert`，随后在 `0x009c66a8`、`0x009c66bc` 两处调用
     `btDbvt::collideTV`，分别遍历动态树和固定树。**QUERY_AUDIT 的 2568 次
     `createProxy` 因此在默认路径对应 5136 次未单列的 `collideTV` 调用
     （每个代理两次）。**
   - `btDbvtBroadphase::setAabb`（ELF `0x009c6fa8`）在移动分支完成
     `btDbvt::update` 后，于 `0x009c714c`、`0x009c7160` 调用
     `btDbvt::collideTTpersistentStack` 查询固定树和动态树；
     `setAabbForceUpdate`（ELF `0x009c75e8`）同样在 `0x009c771c`、
     `0x009c7730` 调用。`QUERY_AUDIT` 实际有 1416965 次 `setAabb`，但没有
     单独统计其中 `docollide` 为真的次数，也没有统计这两个内部调用。
   - `btDbvtBroadphase::calculateOverlappingPairs`（ELF `0x009c7760`）调用
     `collide` 与 `performDeferredRemoval`。默认 `m_deferedcollide=0` 时
     `collide` 不执行整树 `collideTT`，但仍执行树优化、阶段迁移和缓存清理；
     若改为 `1`，`collide` 会在 `0x009c793c`、`0x009c7958` 对整树做
     `collideTTpersistentStack`。
   - `btDbvtBroadphase::aabbTest`（ELF `0x009c6f24`）在 `0x009c6f6c`、
     `0x009c6f80` 调用 `collideTV`；世界 `contactTest` 才会进入它；
     `btDbvtBroadphase::rayTest`（ELF `0x009c6a98`）调用
     `rayTestInternal`；`getAabb` 与 `getBroadphaseAabb` 则直接读取代理
     内联 AABB 或两棵树根节点体积。
   - `btDbvt::insert` / `remove` 的节点平衡和查找也会读写树节点；这是
     DBVT 代理作为树容器存在时的结构维护，而不是游戏逻辑发起的查询。
     如果实验仍保留 DBVT 作为代理容器，就不能声称“完全没有树节点访问”；
     能消除的是对刷新后空间关系的查询依赖。

`btCollisionWorld::updateSingleAabb`（ELF `0x00a05528`）按形状计算世界 AABB
并调用宽相 `vptr+0x20`（DBVT `setAabb`）；`btCollisionWorld::computeOverlappingPairs`
（ELF `0x00a0589c`）调用宽相 `vptr+0x40`（`calculateOverlappingPairs`）。
适配器在 `replace_live.hpp:390,406,411` 正是从这两条路径进入；如果实验在
commit 中不再调用它们，动态刚体叶节点和代理内联 AABB 都不会再刷新。

### 5. 接触回调不是宽相读取

目标 `cBPWorld` 构造安装 `gContactProcessedCallback`；串行回调
`FUN_00857c04` 从持久流形/接触对象取实体和接触点字段，再调用
`cSimulation::OnPhysicsCollision`（ELF `0x00783284`，主函数体一致）；
线程路径 `FUN_00857b88` 将两个实体 ID 和 `cSimulation*` 排入队列，
`FlushContacts`（ELF `0x007576f0`）调用 `OnPhysicsCollision2`
（ELF `0x007833ac`）。游戏消费的是窄相接触通知，不是 DBVT 树或碰撞对数组。
Jolt 适配器通过 `gContactProcessedCallback` 派发 Jolt 输出，属于另一条事件
契约；停止树刷新不会自动解决接触事件等价性。

## 搜索范围

- 样本：`base.apk` 内 `lib/arm64-v8a/libDontStarve.so`，SHA-256
  `72d5...f478`，17500416 字节；不是 `docs/bullet282-android-2.3.1.md:72`
  的 `b02c...` 历史分析副本。
- 原始 ELF：
  - 全量读取 `0x00606000..0x00e8a6ec` 的 `.text`（8931052 字节）；
  - 解析 30606 个非空 `.dynsym` 条目、12144 个 `.rela.plt` 重定位项和
    12145 个 PLT 桩，按 B/BL 立即数扫描并解析 PLT；
  - 重建 `btDbvtBroadphase`、`btCollisionWorld`、`btDiscreteDynamicsWorld`、
    `btHashedOverlappingPairCache`、`btSortedOverlappingPairCache` 的虚表；
  - 对 141 个宽相/世界/对缓存相关目标地址做直接调用和交叉引用核对。
- 游戏对象边界：
  - `SimLuaProxy::FindEntities`、`FindEntities_Registered`；
  - `cEntityManager::Query`、`Query_Dynamic`、`Query_Static`、`QueryPhysics`；
  - `cSpatialHash<cEntity>::ApplyPred` 及 `QueryPred*`、`PhysicsPred`、
    `sRayCastPred`；
  - 全部 `cBPWorld` 成员、全部 `MapGenSim` 成员、全部
    `WorldCollisionMesh::TileCollisionMesh` 成员；
  - 全部 `cPhysicsComponent` 与 `PhysicsLuaProxy` 成员，以及
    `cPhysicsWakerComponent::WakeNearbyEntityPhysics`；
  - `cEntity::RayTest` / `UIRayTest`、`cSimulation::SimPhysicsUpdate` /
    `GetGroundPoint` / `OnPhysicsCollision*`、`FlushContacts`。
- 历史 Ghidra 程序只用于符号名、类型和反编译；关键正常路径已在测量 ELF 上
  逐字节核对后采用。没有执行 `run_analysis`、`save_program` 或任何写项目操作。

## 盲区与不能断言的事项

1. **不是全程序形式化证明。** 静态扫描覆盖了 `.text` 的直接分支、PLT、已知
   虚表和全部能由符号/反汇编确认的持有宽相指针的类型；但对任意整数转指针、
   未命名的间接跳转、内联函数副本、JIT 生成代码和外部模块无法作数学上的
   不存在证明。
2. **运行时不等于静态全量。** 测量只涉及一个 1504 实体场景、两窗各 300 ticks、
   无玩家操作、无船/地形切换/订阅/外部 Mod；JCTX 1 的角色未由样本标识。
   不能据此断言其他场景零读取。
3. **探针覆盖盲区已证实。** `DBVT rayTest` / `aabbTest` / `getAabb` 零命中
   不覆盖 `createProxy -> collideTV`、`setAabb -> collideTTpersistentStack`，
   也不覆盖代理内联 AABB 或缓存数组直接访问。运行计数不能单独作为停树依据。
4. **Ghidra 目标程序版本较旧。** 只读调查未将 `72d5...` ELF 重新导入现有
   Ghidra 项目；历史 `b02c...` 函数与测量样本的主路径做了字节前缀比对，
   但目标符号额外异常清理尾、未列入本次函数清单的其他代码未重新反编译。
5. **跨平台未验证。** Windows、Linux、桌面 macOS 的 Bullet 副本和游戏侧
   调用方不在本次样本内；macOS 只作符号语义参考。
6. **适配器/诊断自身是消费者。** `queries.hpp:46-56` 的 `rayTest`/`aabbTest`
   正控、`replace_live.hpp:32` 的 `getAabb`（仅在 `DJ_PHASES` 诊断启用）以及
   `replace_live.hpp:55-58` 的 `getPairCache()->getOverlappingPairArray()`
   会读取宽相/对缓存。它们不是游戏，但在试停模式下启用会变成新的旧树消费者。
7. **保留 DBVT 代理不等于零节点读取。** 代理创建/销毁仍需 `insert`/`remove`
   和节点平衡；若要求绝对零树访问，需要改变代理容器方案，而不是只跳过刷新。

## 是否足以试停动态树刷新

**足以支持一次受限、可回退的实验；不足以宣布生产路径可无条件停树。**

建议把实验边界写成：

- **只对目标 gameplay 世界**（`summary.json` 标出的 JCTX 3 对应世界）试停，
  不把 JCTX 1 或 `MapGenSim` 的独立世界一起停掉，除非先证明 JCTX 1 的来源。
- **停止** commit 中的逐体 `updateSingleAabb` 和 `calculateOverlappingPairs`，
  并把 `btDbvtBroadphase` 的 `m_deferedcollide`（`+0x11d`）置为 1；否则
  `createProxy` 会在 2568 次新增代理时继续用旧树做 `collideTV` 并写入
  不可信的碰撞对。若不能设置该字节，就必须在实验中显式丢弃/忽略这些新对，
  否则不能称为“树不再被消费”。
- **保留** Bullet 对象、世界对象数组、代理创建/销毁、`m_uniqueId`、碰撞过滤
  字段、MotionState、接触事件桥接和 remove 路径的缓存清理。保留
  `removeOverlappingPairsContainingProxy` 等清理可避免代理释放后的悬挂引用，
  即使其移除成本会上升。
- **保持既有的 fail-closed 条件**：`replace_live.hpp:74` 的
  `getCcdMotionThreshold() || !getTotalTorque().isZero()` 必须继续在接管前
  检查。若以后放宽 CCD 条件，`createPredictiveContacts` 与
  `integrateTransforms` 会直接调用 `convexSweepTest`，进而经宽相
  `rayTest` 访问树，不能在树冻结时静默放行。
- **新增停树报警点**：除现有 20 项探针外，至少记录
  `btDbvt::collideTV`、`btDbvt::collideTTpersistentStack`、
  `btDbvtBroadphase::getBroadphaseAabb` 和 `insert/remove` 的调用来源。
  任何游戏外的新调用者、任何 `rayTest`/`aabbTest`/`convexSweepTest`/
  `contactTest`，都应先刷新或立即停止实验，不能返回旧结果。
- **关闭诊断性再次查询**：试停期间不要同时启用 `DJ_PHASES` 的
  `same_bounds -> getAabb`，也不要把 `queries.hpp` 的正控当作游戏允许的查询；
  它们必须在停树模式下单独处理或退出。

按上述边界，本审计的证据足以开始实验，但结论应记录为“未发现游戏逻辑树消费者，
且代理维护仍存在可控的 Bullet 内部树读取”，而不是“树已无人读取”。
