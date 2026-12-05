# Klei 魔改清单（Android 2.3.1）

DST 的 RakNet 是 Klei vendor 进 `foreign/build/raknet/` 的 fork。本文件列出它相对上游 **RakNet 4.081**
（见 `UPSTREAM.md`）的全部已证差异。**上游 `Source/` 保持逐字未改**，改动只以本清单表达 —— 分歧面就是这份
文档加上 `grep` 得到的符号表，不会污染上游 diff。

本文件基于 **Android 2.3.1** 的符号表。PC / Linux / macOS 侧的证据面完全不同（被 strip，拿不到 API 名），
且结论与这里**不同步**——请看 `KLEI_DELTA_PC.md`。两份清单描述的是同一棵上游树下的两族 vendor 快照。

## 0. 取证方法与可信度

数据源：Ghidra 程序 `/android_libDontStarve_2.3.1.so`（45083 函数 / 37919 有名）。macOS r763928 与 PC 构建在
Ghidra 里基本被 strip（含 `RakNet` 字样的函数为 0），所以走符号丰富的 Android 侧。

```sh
search_strings '6RakNet'   # 分页取完 -> 3865 命中 / 3728 唯一 mangled 符号
c++filt                    # demangle -> 2129 个 RakNet::<类>::<成员> 三元组
```

判定规则：把每个符号的 `<类>`/`<成员>` token 回查上游全树文本；合成构造/析构名（`Foo::Foo`、`Foo::~Foo`）
不参与判定。**结果：3652 / 3728 = 98.0% 判为上游同名，76 行 → 68 个不同的 `类::成员` 判为 Klei 自有。**
逐行明细在 `evidence/android_2.3.1_raknet_symbols.tsv`（首列是该名字串在镜像里的 VA，不是函数地址）。

两条硬限制，读下面所有签名前必须先接受：

- **返回类型不可得**。Itanium mangling 不编码返回类型，`c++filt` 自然也给不出。下面用
  `(inv)` 标"按名字/角色推断"，`?` 标"完全未知"。**参数列表和 const 限定是精确的**（mangling 里有）。
- **函数体不可得**。这里只有声明级信息；要行为就得反编译对应函数。

Android NDK 的 `std::__ndk1::basic_string<char, …>` 即 `std::string`，下文一律简写。

## 1. 影响 ABI / vtable / 布局的结构差异

这一节价值最高，也**不是**从符号表来的。两个独立来源：

1. `docs/superpowers/type-recovery/raknet-review-r1..r5.md`（2026-08-08）——逐字段核对，但对象是
   **i386 32 位 macOS 构建** `dontstarve_steam`（Clang，`uint64_t` 4B 对齐）。
2. `3rd/dst/game_decompiler/types_android_2.3.1.hpp`（2026-12-04）——**arm64** 恢复库，带 ctor store 偏移、
   `_ZTV` / `_ZTI` 地址与 mangled 名。

两份对"哪些成员被加过"结论一致；**绝对字节数不可互相照搬**，见 §1.2。

| 项 | 上游 4.081 | DST 二进制 | 性质 |
|---|---|---|---|
| packet-ID 枚举尾段 | `… ID_NAT_RESPOND_BOUND_ADDRESSES, ID_FCM2_UPDATE_USER_CONTEXT, ID_RESERVED_3..9, ID_USER_PACKET_ENUM` | 同序，但那槽仍叫 `ID_RESERVED_2`；终止符换成 `ID_PACKET_ENUM_SIZE` | **枚举改名 + 厂商扩展** |
| `Replica3` 数据 | 344 = 0x158 | 344 = 0x158，逐字段一致 | 未改 |
| `Replica3` 虚表 | 推算 45 槽 | **40 槽**；新增 `OnUserReplicaPostSerializeTick`(slot 22)；`OnPoppedConnection` 移到 slot 18；`QuerySerialization` 签名变为 `(Connection_RM3*, LastSerializationResult*)` | **虚表重排** |
| `Connection_RM3` | 668 = 0x29C | 672 = 0x2A0（+4 B 尾部成员，ctor 不初始化） | 小幅扩 |
| `ReplicaManager3` | 1088 = 0x440 | 1116 = 0x45C（PRO 后 +3×8 B 字段并重排）；`Update` 重写 | **明确魔改** |
| `SerializeParameters` / `DeserializeParameters` / `LastSerializationResult(BS)` / `PRO` / `RM3World` | 328 / 292 / 16(280) / 16 / 32 | 同上 | 未改 |

### 1.1 平台不同步（重要）

同一个 fork 在两个平台上**快照不同**：

| 枚举槽 | Android 2.3.1 | macOS r763928 / PC |
|---|---|---|
| `ID_NAT_RESPOND_BOUND_ADDRESSES` 之后那槽 | `ID_FCM2_UPDATE_USER_CONTEXT` ✅ | ❌ 仍是 `ID_RESERVED_2` |

macOS 侧逐字节复核过：偏移 5753178 处是
`…ID_NAT_RESPOND_BOUND_ADDRESSES\0ID_RESERVED_2\0ID_RESERVED_3\0…`，且
`ID_FCM2_UPDATE_USER_CONTEXT` 在整个镜像里出现 **0** 次。改名只会单向发生 ⇒
**PC/macOS 那份 vendor 基线早于 Android**，Android 与 4.081 在这一槽上完全一致。
两边都把 `ID_USER_PACKET_ENUM` 换成了 Klei 自己的 `ID_PACKET_ENUM_SIZE`，再往里追加
约 35 个 `ID_DST_*` 与约 22 个 `ID_SHD_*`。

### 1.2 ABI 限定：上表的字节数是 i386 的

r1..r5 全部量在 32 位 Clang i386 上（`__darwin_size_t`=4，`uint64_t` 只 4B 对齐）。同一批类型在 arm64 上
按 `types_android_2.3.1.hpp` 实测如下 —— **字段集合完全相同，只是对齐/指针宽度不同**，
所以"某类型没被魔改"这个定性结论可迁移，具体尺寸不可：

| 类型 | i386（r1/r4/r5） | arm64（2.3.1 恢复库） | 差异来源 |
|---|---|---|---|
| `RakNetGUID` | 12 | 16（`qwG`@0 + `wSystemIndex`@8 + pad6） | u64 对齐 4→8；MSVC x64 也会是 16 |
| `NetworkIDObject` | 24 | 40（vptr + 4×8） | 同上 |
| `SystemAddress` | 20 | 24（addr16 + debugPort2 + systemIndex2 + pad4） | 结构相同，仅补齐 |
| `BitStream` | 276 | 288 | 同上 |
| `LastSerializationResultBS` | 280 | 296（= BitStream 288 + indicesToSend，由 `Replica3` 里 0x50→0x178 的跨度反推） | 同上 |
| `Replica3` | 344 = 0x158 | ≈400 = 0x190（派生类字段一律放在 0x190） | 同上 |
| `PRO` | 16 | 16 | 无（唯一跨 ABI 不变的） |

⇒ **别把 344/672/1116 当通用值写进 hook 或 struct 定义。**换目标架构必须重新量。

### 1.3 虚表：哪些真被改了

用 `types_android_2.3.1.hpp` 记录的虚函数顺序对比本树 `Source/*.h` 的声明序：

| 类 | 结论 | 证据 |
|---|---|---|
| `PluginInterface2` | **未改** | 上游 17 项（dtor + 16）与恢复库槽序逐项同名同序：`~PI2, OnAttach, OnDetach, Update, OnReceive, OnRakPeerStartup, OnRakPeerShutdown, OnClosedConnection, OnNewConnection, OnFailedConnectionAttempt, UsesReliabilityLayer, OnDirectSocketSend, OnDirectSocketReceive, OnReliabilityLayerNotification, OnInternalPacket, OnAck, OnPushBackPacket`；`_ZTVN6RakNet16PluginInterface2E @0xed9cf0` |
| `NetworkIDObject` | **未改** | 上游 7 项与恢复库逐项同名同序；`_ZTVN6RakNet15NetworkIDObjectE @0xed95d0` |
| `RPC4` | **未改**（i386 侧） | r3：18 槽 = 17 虚函数 + D1/D0 双槽 + 2 个 0 终止，`_ZTV` @0x45b568 |
| `Connection_RM3` | **插了一个虚函数** | 上游第 3 个自有虚函数 `GetConstructedReplicas` 之后插入 `SerializeMessageHeader(BitStream&, unsigned char, unsigned char) const`（arm64 `_ZNK6RakNet14Connection_RM322SerializeMessageHeaderERNS_9BitStreamEhh @0xa57248`），**其后每个虚函数整体后移一位**，总数 15 → 16。上游根本没有这个方法名。**x64 macOS + Windows x64 已独立复核，见 §1.5** |
| `Replica3` | **加了新虚函数；删了若干旧的** | `_ZN6RakNet8Replica330OnUserReplicaPostSerializeTickEv` 在 arm64（`types_android_2.2.1.hpp:1679` @0x896d10）、x64 macOS（vtable slot 23）、i386（r1 slot 22）三处都在，且 DST 侧 `cNetworkComponent`(@0x7e628c)、`cNetworkClientObject2`(@0x93b3a0) 各自 override ⇒ 端到端接上了。完整槽序：**x64 实测 39 槽已具名（§1.5）**，对上游 45 槽 |

`Connection_RM3` 这条与 r1 冲突：r1（更旧的 i386 构建）写的是"虚表 16 槽 = 原版数量 ✓，无新增虚函数"。
现在 x64 macOS 与 Windows x64 都直接读到了带 `SerializeMessageHeader` 的 vtable，
⇒ 那是后续版本才加的补丁，与 §1.1 的平台分叉同源。**按新版本为准，r1 该行作废。**

### 1.4 一段丢失的历史

`raknet-review.md` 记着 2026-08-10 曾把那三处魔改回写进当时的 `3rd/RakNet/Source/ReplicaManager3.h/.cpp`
（`UNKNOWN_0x29C` / `UNKNOWN_0x1C/24/2C/34` 等命名）。那份工作副本从未入库（`.gitignore` 一直排除 `3rd/RakNet/`），
现在磁盘上也不存在了。本树是重新 vendor 的**纯上游**，所以那些回写没有留下来——要复现得照本节重做。

### 1.5 非 Android 平台的独立复核（x64 macOS + Windows x64）

§1.2/§1.3 的结论原来只站在 arm64 一侧。这里用两个非 Android 构建重新量了一遍，全部对上。

**选用的程序**：`macos_dontstarve_steam_x64_r759671`（25870 函数 / **17577 有名**，是本仓非 Android 构建里
唯一保留 RakNet 符号面的；r763928 与 Linux 全被 strip，见 `KLEI_DELTA_PC.md` §1）。

#### Replica3 数据布局：x64 == arm64，i386 是 ABI 差异

ctor `Replica3::Replica3` @`0x1003fb936` 的 store 序列：

```
vtable  -> &PTR_FUN_100607be0          @0x00
NIDO base                            0x00..0x27   (40 B)
creatingSystemGUID                        @0x28   (16 B)
deletingSystemGUID                        @0x38   (16 B)
lastSentSerialization (BitStream ctor)    @0x50   (下一字段在 0x178 ⇒ 296 B = LSRBS)
bForceSendUntilNextUpdate                 @0x178
lsr                                       @0x180
referenceIndex = -1                       @0x188
⇒ sizeof = 0x190 = 400，派生类字段一律落在 0x190
```

与 `types_android_2.3.1.hpp` 逐偏移一致 ⇒ **SysV/MSVC x64 与 arm64 同构，i386 的 344 纯粹是 4 字节对齐**。
§1.2 那张表据此从"推断"升级为"两架构实测互证"。

#### Connection_RM3 虚表：插入点坐实，且跨编译器成立

| | x64 macOS r759671（Itanium vtable @`0x100607b50`） | Windows x64 r759671（MSVC vftable） |
|---|---|---|
| 总槽数 | **16** | —（MSVC vftable 前导布局不同，不比对绝对索引） |
| dtor | slot 0/1 (`0x1003fa958` / `…95a`) | — |
| `AllocReplica`(纯虚) | slot 2 = `__cxa_pure_virtual` @`0x1007c6d00` | — |
| `GetConstructedReplicas` | slot 3 | `0x14053fae0` |
| **`SerializeMessageHeader` ★插入** | **slot 4** (`0x1003fb91a`) | **紧邻 +8** (`0x14038d8d0`) |
| 上游槽 4..11 八项 | slot 5..12，逐个命名核对，各后移一位 | 同样落在其后 |
| `SendSerialize` | slot 13 (`0x1003faa0a`) | `0x14038e510`，距 `GetConstructedReplicas` 同为 **10 槽** |
| `SendSerializeIfChanged` | slot 14 | `0x14038e740` |
| `SendConstruction` | slot 15 (`0x1003fb030`) | `0x14038f810` |

⇒ 上游 15 槽 → DST 16 槽，**唯一的结构变化就是 `SerializeMessageHeader` 插在上游第 3 个自有虚函数之后**，
其后每一项精确后移一位。这一条同时适用于 Itanium 与 MSVC 两种 vtable 约定。

#### Replica3 虚表（x64 实测 39 槽，vtable @`0x100607be0`）

```
 0,1        dtor D2/D0（两个相邻 stub）
 2..7       NetworkIDObject 六项：SetNetworkIDManager, GetNetworkIDManager, GetNetworkID,
            SetNetworkID, SetParent, GetParent          ← 与上游同名同序，未改
 8..38      Replica3 自有 31 槽，其中 10 槽是 __cxa_pure_virtual
            具名者含 QueryDestruction(10), QueryRelayDestruction(12),
            SerializeConstructionExisting(15), DeserializeConstructionExisting(16),
            OnPoppedConnection(18), OnUserReplicaPreSerializeTick(21),
            ★OnUserReplicaPostSerializeTick(23), Deserialize(25), PreDestruction(26),
            Query{Construction,RemoteConstruction}_{Client,Server}Construction(27..30),
            QueryConstruction_PeerToPeer(31),
            QuerySerialization_{Client,?,Server}Serializable(32..34),
            QuerySerialization_PeerToPeer(35),
            QueryActionOnPopConnection_{Client,Server,PeerToPeer}(36..38)
 39,40      0（vtable 结束）
```

- 上游声明 2（dtor）+ 6（基类方法）+ 37（自有）= **45 槽**；实测 **39 槽** ⇒ 净 −6 = **删 7 增 1**。
  具体是哪 7 个见下一小节。
- ⚠️ **Mach-O 侧的名字不可全信**：这个 vtable 没有 `_ZTV` 符号（PTR 未命名），且部分槽落在 DST 代码簇，
  Ghidra 会把 ICF 折叠后的地址标成邻近的 DST 函数（例如 slot 25 被标成 `cNetworkClientObject2::Deserialize`）。
  **槽数可信，逐槽名字要以 ELF 侧为准。**已实测到一例：x64 slot 21 被 Ghidra 标成
  `OnUserReplicaPreSerializeTick_44390`，而同一函数的分析注释里写着
  `folded copy … alias: RakNet::Replica3::OnUserReplicaPostSerializeTick`——ICF 把两个同体函数折叠后，
  符号名指向了 DST 那一份。所以"x64 有 PreSerializeTick、Android 没有"这类结论**不能只看名字下**，
  必须回到具名 `_ZTV` 的一侧（下一小节）。
- ⚠️ **纠正一个曾经的误判**：`QueryConstruction_ClientConstruction` / `_ServerConstruction` / `_PeerToPeer`、
  `QuerySerialization_*Serializable`、`QueryActionOnPopConnection_{Client,Server,PeerToPeer}` 这一整套
  **上游 4.081 本来就有**（`Source/ReplicaManager3.h` 内 18 处命中），不是 Klei 加的。
  Klei 在 `Replica3` 上真正新增的虚函数只有 `OnUserReplicaPostSerializeTick` 一个。

#### Replica3 到底删了哪 7 个：以 Android `_ZTVN6RakNet7Replica3E` 为准

Android 侧的 vtable 是**有符号的**（ctor `RakNet::Replica3::Replica3` @`0x00a59130` 存的是具名
`PTR__Replica3_00fd4b38`），所以逐槽名字可信。它同样是 **39 槽**、同样 10 个 `__cxa_pure_virtual`——
与 x64 macOS 结构一致，但名字对得上上游，可以据此定删除集。

纯虚数量给了硬约束：上游 12 个纯虚，DST 只剩 10 个纯虚槽 ⇒ **必有 2 个纯虚被删**；
上游 25 个非纯虚，DST 只剩 20 个可对上的具名槽 ⇒ **必删 5 个非纯虚**。合计 7。

| # | 被删的上游虚函数 | 上游纯度 | 判定依据 |
|---|---|---|---|
| 1 | `PostSerializeConstruction` | 有默认实现 | 四个名字在**全部 5 个构建**里函数数为 0；中段恰好缺 4 槽 |
| 2 | `PostDeserializeConstruction` | 有默认实现 | 同上 |
| 3 | `PostSerializeConstructionExisting` | 有默认实现 | 同上 |
| 4 | `PostDeserializeConstructionExisting` | 有默认实现 | 同上 |
| 5 | `OnUserReplicaPreSerializeTick` | 有默认实现 | Android 的 Replica3 vtable 里没有这个槽。**曾一度写成"PC/macOS 有 ⇒ 平台分叉"，现予撤回**：Windows x64 与 Android 的符号数同为 0，只有 macOS r759671 有 3 个；且那个符号本身带 ICF alias 注释。所以只能断言"Android 侧不存在"，不能断言平台差异 |
| 6 | `SerializeDestruction` | 纯虚 | **已定死**：它出现在派生类 `cNetworkClientObject2` vtable 的 **slot 42**——在继承块（0..38）与 DST 自加虚函数（39 `StopTracking`、40 `IsRetired`、41 `GetName`）之后。基类若仍声明它，覆写只能占用继承位，不可能被追加到末尾 |
| 7 | `DeserializeDestruction` | 纯虚 | 同上，**slot 43**（紧跟 42）。x64 派生类同样是追加形态（slot 43/44） |

⇒ slot 17 的唯一幸存者就是 **`QueryActionOnPopConnection`**（纯虚保留）。直接证据：
`cNetworkClientObject2` 在 **slot 17** 实现了它（Android `0x0093b2a8`、x64 `0x100315b24`），
而基类那一格是 `__cxa_pure_virtual`。

还有一个更漂亮的闭合验证——**10 个幸存纯虚槽与派生类的 10 个实现一一对应**：

| Replica3 纯虚槽 | 上游纯虚 | `cNetworkClientObject2` 的实现 |
|---|---|---|
| 8 | `WriteAllocationID` | `0x0093ba2c` |
| 9 | `QueryConstruction` | `0x0093b200` |
| 11 | `QueryRemoteConstruction` | `0x0093b234` |
| 13 | `SerializeConstruction` | `0x0093ac70` |
| 14 | `DeserializeConstruction` | `0x0093ada8` |
| 17 | `QueryActionOnPopConnection` | `0x0093b2a8` |
| 19 | `DeallocReplica` | `0x0093ba9c` |
| 20 | `QuerySerialization` | `0x0093b248` |
| 22 | `Serialize` | `0x0093b184` |
| 24 | `Deserialize` | `0x0093b1f8` |

上游 12 个纯虚减去被删的 `SerializeDestruction` / `DeserializeDestruction` 正好等于这 10 个，
一个不多一个不少 —— 删除集至此完全确定，不再是推断。

#### DST 自己的 replica 类树：尾巴上的私有虚函数（hook 前必读）

上面那批"上游没有的名字"不是散落在某个类上，而是构成一条**DST 私有的继承链**，从 `Replica3` 接出去。
证据来自 ctor 的基类调用 + RTTI + 三个类的 vtable 实测：

```mermaid
classDiagram
  NetworkIDObject <|-- Replica3
  Replica3 <|-- cNetworkReplica
  cNetworkReplica <|-- cNetworkTileRegion
  cNetworkReplica <|-- cNetworkClientObject2
  cEntityComponent <|-- cNetworkComponent
  cNetworkReplica <|-- cNetworkComponent
```

边上的语义（图里画不下）：`Replica3` 39 槽 / `sizeof 0x190`；`cNetworkReplica` 加 39..41 三个虚函数、
无自有字段（`sizeof` 仍 `0x190`）；`cNetworkClientObject2` 一路加到 48（共 49 槽），自有字段从 `0x190` 起；
`cNetworkTileRegion` 只加 `ConstructionRequest*` + `Notify`，没有 SD/DD；
`cNetworkComponent` 是多继承，`cNetworkReplica` 子对象在 `+0x20`。

关键实测：

| 事实 | 证据 |
|---|---|
| `cNetworkClientObject2` **直接**沿 `cNetworkReplica`→`Replica3` 单继承 | ctor `0x0093a38c` 里 `RakNet::Replica3::Replica3((Replica3*)this)`；`cNetworkReplica` 无自有字段、ctor 被内联掉，所以看到的是 Replica3 的 ctor |
| `sizeof(cNetworkReplica) == sizeof(Replica3) == 0x190` | 派生类自有字段都从 `0x190` 开始（两个叶子都是），RTTI `_ZTI15cNetworkReplica` 的 base = `Replica3@0` |
| **`cNetworkReplica` 只加 3 个虚函数**：39 `StopTracking`、40 `IsRetired`、41 `GetName` | `cNetworkComponent` 的**次基表**（存在 `this+0x20`，`PTR__cNetworkComponent_00fc40b8`）长度正好 42 槽，尾部三格是 `non-virtual thunk to cNetworkComponent::{StopTracking,IsRetired,GetName}` —— thunk 只因 `+0x20` 的 this 调整 |
| 四个 `*ConstructionRequest*` **不在公共基类里**，是各具体类自己声明的 | `cNetworkClientObject2` 把 `SerializeDestruction`(42)/`DeserializeDestruction`(43) 插在 44..47 之前；若这四个由 `cNetworkReplica` 声明，它们必须固定占 42..45，位置会撞车。三个类各有独立实现地址（`cNetworkClientObject2` `0x93bacc..d8`、`cNetworkComponent` `0x7d7e50..74`、`cNetworkTileRegion` 另有一套） |
| `cNetworkComponent` 把 `Replica3` 的全部 31 个自有虚函数都实现了（0 纯虚） | 其次基表 8..38 无一格等于 `__cxa_pure_virtual`(`0x11c9110`)，全指向 `0x7d7xxx` 区间；对比 `cNetworkClientObject2` 保留 10 个"基类纯虚 + 本类实现" |
| slot 38 边界第三次被交叉确认 | 三个不同的表（`Replica3` 本体、`cNetworkClientObject2`、`cNetworkComponent` 次基表）在 index 38 上都落在**同一个地址** `0x00a592dc`（`BroadcastDestruction`，未被覆写） |

`cNetworkClientObject2` 尾部逐槽（Android 2.3.1，签名取自反编译注释里的限定名）：

| idx | 签名 | 地址 | 备注 |
|---|---|---|---|
| 39 | `void StopTracking(RakNetGUID const&)` | `0x0093baa8` | 空体 |
| 40 | `unsigned char IsRetired()` | `0x0093baac` | |
| 41 | `char* GetName() const` | `0x0093bab4` | |
| 42 | `void SerializeDestruction(BitStream*, Connection_RM3*)` | `0x0093bac0` | 空体；**上游有、基类被删的那个** |
| 43 | `unsigned char DeserializeDestruction(BitStream*, Connection_RM3*)` | `0x0093bac4` | 同上 |
| 44 | `void SerializeConstructionRequestAccepted(BitStream*, Connection_RM3*)` | `0x0093bacc` | |
| 45 | `… DeserializeConstructionRequestAccepted(...)` | `0x0093bad0` | |
| 46 | `… SerializeConstructionRequestRejected(...)` | `0x0093bad4` | |
| 47 | `… DeserializeConstructionRequestRejected(...)` | `0x0093bad8` | |
| 48 | `void NotifyReplicaOfMessageDeliveryStatus(RakNetGUID, unsigned int, bool)` | `0x0093badc` | 空体；`cNetworkTileRegion` 也有，`cNetworkComponent` **没有** |

⇒ **49 槽**（0..48）。原先记的 52 是把紧邻数据当成槽了：index 50 的值 `0x0005469b5` 是奇数，
AArch64 指令地址不可能落在那儿；index 51 `0x000fc4208` 也查不到函数。这正是"首个零之后即表尾"这条
启发式会踩的坑的反向版本 —— 这次是没零可依，只能靠**目标必须是合法代码地址**来截断。
index 49 那格恰好等于 `__cxa_pure_virtual`，无法判定是 Klei 留下的未实现纯虚还是邻表首格；对 hook 无影响。

**x64 r759671 的尾巴不完全一样**（同为 49 槽，但内容错位一格）：index 39 是一格空体桩、却带着
`RakNet::Replica3::BroadcastDestruction` 的 mangled name，然后才是 `StopTracking`(40)、`IsRetired`(41)、
`GetName`(42)、SD(43)、DD(44)、`ConstructionRequest*`(45..48)，而且**整个构建里没有
`NotifyReplicaOfMessageDeliveryStatus` 这个符号**。所以：

> **尾巴上的绝对下标是「构建 + 具体类」的函数，绝不能跨构建或跨类硬编码。**
> 只有 0..38 是 RakNet 契约（本次已在 Android/x64 双 ABI 上证同），可以按偏移 hook；
> ≥39 一律要先按当前构建重新对齐一次。

另一个必须记住的形状差异：`cNetworkComponent` 是**多继承**，`cNetworkReplica` 子对象在 **+0x20**，
有两个 vptr（`+0` 走 `cEntityComponent`，`+0x20` 走 `Replica3`）。拿 `Replica3*` 去 hook 服务端实体组件时，
指针本身带 `+0x20` 偏移，且它的次基表里全是 `+0x20` 调整的 non-virtual thunk —— 按"同一函数地址"去匹配会漏。

#### 尾巴虚函数的调用点：xref 通道绕不过去，改用 .text 字节扫槽位派发

先说 xref 为什么没用。`load_tool_group("xref")` 之后 `get_xrefs_to` 对十个尾巴地址逐个查（Android），
**CALL 类型引用数为 0**，每个地址只有三类引用：

| 引用类型 | 例子 | 含义 |
|---|---|---|
| `DATA` ×2 | `0x00fc9870…`、`0x0063b400…` | vtable 槽本身 + 另一张同指针表 |
| `INDIRECTION` ×1 | `0x005d6f14…` | 又一张指针表（非代码） |
| `EXTERNAL` | Entry Point | 导入面伪影 |

也就是说这些函数**只被虚派发**，静态上没有任何直接 `bl`。所以只能反过来找**派发点**。

可行的通道（本轮验证有效）：把 `.text` 整段读下来，本地按 AArch64 编码配对
`LDR xt,[xn,#off]` + `BLR xt`：

```
LDR (imm, 64-bit):  word & 0xFFC00000 == 0xF9400000 , off = ((word>>10)&0xFFF)*8
BLR:                word & 0xFFFFFC1F == 0xD63F0000 , Rn = (word>>5)&0x1F
再加约束：off ∈ {8*slot}（slot 8..48）、该基址寄存器最近一次是 `ldr xb,[xa,#0]`（取 vptr）、
          两条指令间距 ≤10
```

`.text` = `0x00706000..0x00f8a6eb`（8.93 MB），分 9 段各 1 MB 读完。结果：

| 项 | 数 |
|---|---|
| slot 8..38（RakNet 契约）派发点 | 3959 |
| slot 39..48（DST 尾巴）派发点 | **115**，落在 **83** 个不同函数里 |
| 每槽分布 | 39:11 / 40:16 / 41:16 / 42:24 / 43:6 / 44:10 / 45:12 / 46:4 / 47:14 / 48:2 |

**这个通道有假阳性，而且不少。** `0x138..0x180` 在别的类里就是普通字段偏移：反编译
`FUN_00bc13a0`（看起来 6 次调 `SerializeDestruction`）结果是 freetype —— 里面写着 `FT_MulDiv`；
`RAND_DRBG_*`/`EC_KEY_*`/`CRYPTO_gcm128_*`/`FT_Get_*`/Bullet 的 `stepSimulation` 全是撞上的。
压噪声要叠三重过滤：**共派发**（同函数还派发 canonical 槽）、**地址聚簇**（`cNetwork*` 具名函数聚在
`0x7d5fe4..0x7d915c` 与 `0x93a38c..0x996c3c`）、**反编译看限定类型**。

三重过滤后**已证实**的调用点（括号内是反编译里看到的实参个数与出现的类型名）：

| 槽 | 调用者 | 站点 | 证据 |
|---|---|---|---|
| 41 `GetName()` | `cNetworkManager::GetClientName` | `0x7d7f64` | `(**(code**)(*plVar2 + 0x148))()`，函数里出现 `cNetworkComponent` |
| 41 | `NotifyNetworkClientRemoved` | `0x94dc4c`(+0x148) | 出现 `cNetworkClientObject2` / `cNetworkRPCManager` |
| 39 `StopTracking(guid)` | `UpdateDisconnectNotificationQueue` | `0x94afa4`(+0x138) | 出现 `cNetworkManager` |
| 39 + 40 | `CloseConnection` | `0xa2ddbc`：`+0x138`、`+0x140` | 同一函数里两个槽都派发了；出现 `RakPeer` |
| 40 `IsRetired()` | `QueryReplicaList` | `0x97f81c`(+0x140) | 出现 `Replica3` / `cNetworkReplicaManager` / `cNetworkConnection` —— 列举 replica 时过滤已退役的 |
| 42 `SerializeDestruction(bs,conn)` | `PushNotificationToProducer` | `0xa2e35c`(+0x150) | `(**(code**)(*(long*)this + 0x150))(this,&local_b0)`；出现 `RakPeer` / `Packet` |
| 45 `DesConstructionRequestAccepted` | `DebugPrintNetwork` | `0x94e780`：`**(this+0x240) + 0x168` | 出现 `ReplicaManager3` / `cNetworkManager` |

语义上一眼说得通：**连接拆除**路径同时用 `IsRetired` + `StopTracking`（`CloseConnection` 三兄弟都在），
**列举/展示**路径用 `IsRetired` 与 `GetName`，**发送销毁**走 `SerializeDestruction`。

未证实：slot 43 `DeserializeDestruction`（唯一候选 `FUN_00c1cab0` 的 `+0x158` 调用形如 3 实参，
与本函数 2 参数签名不符，且该函数无 Replica 相关类型）、slot 44/46/47/48。
`NotifyReplicaOfMessageDeliveryStatus` 全局只有 2 个候选点（`~RakPeer` @`0xa29c84`、`FUN_00ea7658`），
量级上像是几乎不走的路径。

**动态下断这条路在本机是堵的（已取证，别再试 lldb）**：客户端与 macOS 专用服务器二进制
（`dontstarve_dedicated_server_nullrenderer_1`，6.7 MB，本机确实有）都是
`flags=0x10000(runtime)` 硬化运行时，Klei 签名（TeamID `Q55YTJ84EN`），entitlements 只有
`allow-dyld-environment-variables` + `disable-library-validation`，**没有 `get-task-allow`**；
SIP = enabled，本机 codesigning identity = 0 ⇒ 既不能自签替换也拿不到 task port。
唯一被放开的入口就是本仓库已在用的 `DYLD_INSERT_LIBRARIES`（`Contents/MacOS/libInjector.dylib`）。

真要做，成本是三件事叠起来：①当前安装的这份 macOS 构建对这些虚函数**零符号**
（`IsRetired` / `ConstructionRequest` 命中数 0，而老一档 r759671 分别是 6 / 12），
得先跨构建把落点找回来；②写注入探针做内联 hook，打印调用者返回地址；
③**要有人开一局**——纯 headless 分片对跑不出 RM3 销毁/投递流量。
本轮按用户决定停在这里，不投入。

对齐后 Android 完整槽序（`_ZTVN6RakNet7Replica3E` @`0xfd4b38`）：

```
 0,1   ~Replica3 D2/D0                       0x00a591c8 / 0x00a592d8
 2..7  NetworkIDObject 六项                   与上游同名同序，未改
 8     PURE          WriteAllocationID
 9     PURE          QueryConstruction
10     QueryDestruction                      0x0093ba88
11     PURE          QueryRemoteConstruction
12     QueryRelayDestruction                 0x0093ba90
13     PURE          SerializeConstruction
14     PURE          DeserializeConstruction
15     SerializeConstructionExisting         0x007d7edc
16     DeserializeConstructionExisting       0x007d7ee0
17     PURE          QueryActionOnPopConnection        （派生类在 17 实现它 ⇒ 就是它）
18     OnPoppedConnection                    0x0093ba98
19,20  PURE          DeallocReplica / QuerySerialization
21     ★OnUserReplicaPostSerializeTick       0x00983dec   （Klei 新增，插在这里）
22     PURE          Serialize
23     OnSerializeTransmission               0x007d7ee8   （保留！x64 侧曾误判为已删）
24     PURE          Deserialize
25     PreDestruction                        0x007d7eec
26..37 Query{Construction,RemoteConstruction}_{Client,Server,PeerToPeer}
       + QuerySerialization_{Client,Server,PeerToPeer}Serializable
       + QueryActionOnPopConnection_{Client,Server,PeerToPeer}   ← 12 项与上游 25..36 完全一致
38     BroadcastDestruction                  0x00a592dc   （保留！紧跟 D0 dtor，RakNet 代码段）
```

注意 15/16、23、25 这几个 RakNet 默认实现落在 `0x007d7edc..0x007d7ef4` 这 24 字节里——都是空体
`{}`，被链接器排在一起，这是"它们是上游默认实现而非 DST 覆盖"的旁证。

**这 7 个已完全确定**（见上面的删除表与一一对应验证）。原先留的"三选二未知"已闭合。

方法上值得记一笔：定位这类"基类删了虚函数"的最强证据不是调用点，而是**派生类的 vtable**——
被删的名字会以**新虚函数**的身份出现在继承块之后。`cNetworkClientObject2` 正是这样把
`SerializeDestruction`/`DeserializeDestruction` 追加到 42/43 的，一眼可辨。

#### 平台到底分不分叉：`Replica3` **没有**分叉（撤回"x64 删了 `BroadcastDestruction`"）

先前那条"x64 把 `BroadcastDestruction` 挪出基类"的说法是**错的**，来源是把两件事混在一起：
①比较的是**派生类尾部的相对位置**；②信了 x64 上一个错标符号。

判决性证据三条：

1. **槽数与纯度签名逐位相同。** 用上游 `class Replica3`（`ReplicaManager3.h:842..1098`）解析出 37 个自有虚函数
   （12 纯虚），扣掉已确定的 7 个删除项、加回 Klei 插入的 `OnUserReplicaPostSerializeTick`，
   得 31 个自有槽 ⇒ 总 39 槽（0..38）。实测两侧 8..38 的纯度串都是
   `PP.P.PP..P.PP.P.P..............`，与预测逐字符相同：

   | | 自有槽 | 总槽 | 8..38 纯度串 |
   |---|---|---|---|
   | Android `_ZTVN6RakNet7Replica3E` | 31 | 39 | `PP.P.PP..P.PP.P.P..............` |
   | x64 `PTR_FUN_100607be0`（`Replica3::Replica3` @`0x1003fb936` 存的就是它） | 31 | 39 | `PP.P.PP..P.PP.P.P..............` |

2. **slot 38 的函数体就是上游 `Replica3::BroadcastDestruction` 的原文。**
   上游 `ReplicaManager3.cpp:2404`：`replicaManager->BroadcastDestruction(this, UNASSIGNED_SYSTEM_ADDRESS);`
   - x64 `0x1003fb9fe`：`ReplicaManager3::BroadcastDestruction(*(this + 0x48), this, &DAT_1006be5f0)` ✅
   - Android `0x00a592dc`：`*(ReplicaManager3 **)(this + 0x48)` → `RM3::BroadcastDestructionList` ✅
   顺带定出一个新布局事实：**`Replica3::replicaManager` 在 `+0x48`**，两个 ABI 一致。

3. **Android 符号表直接叫这个名字**：slot 37 = `QueryActionOnPopConnection_PeerToPeer`(`0x00a596d8`)、
   slot 38 = `BroadcastDestruction`(`0x00a592dc`)，与位置预测吻合。

那 x64 的"多出来的一个"是什么？是**派生类尾部**的条目，不是基类的：

| 派生类 `cNetworkClientObject2` 尾部 | x64 (49 槽) | Android (52 槽) |
|---|---|---|
| 继承块 | 0..38（含 `BroadcastDestruction`） | 0..38（同） |
| 追加 | **39 `BroadcastDestruction`（空体桩 `0x100316256`）** | – |
| 追加 | 40 `StopTracking`, 41 `IsRetired`, 42 `GetName` | 39 `StopTracking`, 40 `IsRetired`, 41 `GetName` |
| 追加 | 43/44 `Serialize/DeserializeDestruction` | 42/43 同名两项 |
| 追加 | 45..48 四个 `*ConstructionRequest*` | 44.. 同名若干 + 更多 |

x64 那个 index-39 条目反编译出来是 `void RakNet::Replica3::BroadcastDestruction(void) { return; }`——
与基类真正那份（`0x1003fb9fe`，有实体）**同一个 mangled name、两个不同地址**。这是构建版本漂移 +
重名符号造成的假象，不是"基类删了一个虚函数"。两侧尾部长度差（49 vs 52）同理属于版本差异。

**因此写进规矩里的两条**（本机 Mach-O 侧已被证实会犯错两次）：

- Mach-O 的符号名**不能单独作准**。实证 1：基类 slot 38 被标成
  `QueryActionOnPopConnection_PeerToPeer`，而它的函数体是 `BroadcastDestruction` 的原文。
  实证 2：两个不同地址同时符号化成 `RakNet::Replica3::BroadcastDestruction`。
- 判 vtable 形状只认三样东西：**槽位序号 + 纯度串 + 函数体内容**；符号名只在 ELF 侧（Android symtab）
  可作交叉验证。


#### Klei RM3 补丁函数的符号存在性矩阵

| 名字 | Win r759671 | Win r756039 | macOS r759671 | Linux r756039 | macOS r763928 |
|---|---|---|---|---|---|
| `SerializeMessageHeader` | ✅ | ✅ | ✅ `0x1003fb91a` | ✗ | ✗ |
| `OnFramePacket` | ✅ | ✅ | ✅ `0x1003f88ca` | ✗ | ✗ |
| `OnDestruction` | ✅ | ✅ | ✅ `0x1003f863a` | ✗ | ✗ |
| `OnUserReplicaPostSerializeTick` | ✅ | ✅ | ✅ ×5 | ✗ | ✗ |
| `SetBucketCount` | ✗ | ✗ | ✅ `0x1003fbc3a` | ✗ | ✗ |
| `NetworkIDManager::SetLocalRange` | – | – | ✅ `0x1003d7d30` | ✗ | ✗ |

✗ 一律伴随"该程序几乎无符号"（Linux 3668/14720、macOS r763928 2027/26601），**不构成缺席证据**。

#### 反方向：socket 后端层在 PC 上找不到

x64 macOS r759671 里 `EOS*`、`Epic*`、`PreConnect`、`GetBoundAddress`、`IsEncryptedSocket`、
`SteamSocketInterface` 的函数命中数全为 **0**，而同一程序里 `RakPeer`/`ReliabilityLayer`/`FileListTransfer`
等 RakNet 符号有数十个 —— 说明这不是"符号面太薄看不见"。结合 `KLEI_DELTA_PC.md` §3.5 的字符串证据，
**EOS/Xbox/Steam socket 后端倾向为移动端独有**，仍按弱证据口径记录。

## 2. Socket 后端接缝（Klei 自有，上游完全没有）

这是本轮最大的发现：**Klei 的 fork 不是 2014 年的冻结副本**。上游 4.081 里没有 EOS、没有
socket 种类分发、没有 socket 层可覆写点。

### 2.1 EOS（Epic Online Services）

Android 上**真的在用**：导入表 593 项里有 25+ 个 `EOS_*`
（`EOS_Initialize`、`EOS_Platform_Create/Tick/Release`、`EOS_Platform_GetP2PInterface`、
`EOS_P2P_SendPacket/ReceivePacket/AcceptConnection/CloseConnection/SetRelayControl` 及一组
`AddNotify*`、`EOS_Connect_Login`），并有桥接类 `EpicManager::{Send,Receive,AcceptConnection,CloseConnection,ConvertProductUserId,EOS_PlatformHandle}`。
EOS 是 2018 年后的技术，却住在基线 4.081 的库里。

按要求只做头文件接缝，实现在 `klei/RakNetKleiPlatform.hpp` 里保持不透明。

```
(inv) bool     RakNet::CreateEOSSocket(RakPeer*, unsigned char, SystemAddress, unsigned int, RakNet::SocketType)
               // RakNet::SocketType 上游不存在，是 Klei 新增的枚举/类型；底层类型未知
(inv) void     RakNet::DestroyEOSSocket(RakPeerSocket*)
(inv) bool     RakNet::IsEOSSocket(RakPeerSocket*)
(inv) int      RakNet::GetEOSSocketIndex(RakPeerSocket*)
(inv) bool     RakNet::AddEOSNetConn(RakPeerSocket*, unsigned char, EOS_ProductUserIdDetails*)
(inv) bool     RakNet::AddEOSNetConn(RakPeerSocket*, unsigned char, EOS_ProductUserIdDetails*, SystemAddress)
(inv) void     RakNet::RemoveEOSNetConn(RakPeerSocket*, EOS_ProductUserIdDetails*)
(inv) ?        RakNet::GetEOSNetConn(RakPeerSocket*, SystemAddress, unsigned char*, bool*)
(inv) SystemAddress RakNet::GetAddressFromEOSNetConn(RakPeerSocket*, EOS_ProductUserIdDetails*, unsigned char)
(inv) bool     RakNet::IsEOSNetConnConnected(RakPeerSocket*, EOS_ProductUserIdDetails*)
(inv) void     RakNet::SetEOSNetConnConnectionState(RakPeerSocket*, EOS_ProductUserIdDetails*, bool)
(inv) bool     RakPeer::PreConnect(char const*, unsigned short, EOS_ProductUserIdDetails*)
```

### 2.2 socket 种类分发

上游只有 `RNS2_Berkley` / `RNS2_NativeClient` / … 这类按平台二选一的编译期选择；Klei 加了运行期分派。

```
(inv) RakPeerSocket* RakNet::CreateRakSocket(RakPeer*, RakNetSocket2*)
(inv) RakPeerSocket* RakNet::CreateXboxSocket(RakPeer*, RakNetSocket2*)
(inv) RakNetSocket2* RakNet::GetRakSocket(RakPeerSocket*)
(inv) bool           RakNet::IsRakSocket(RakPeerSocket const*)
(inv) bool           RakNet::IsXboxSocket(RakPeerSocket const*)
(inv) bool           RakNet::IsSteamSocket(RakPeerSocket*)
(inv) ISteamNetworkingSockets* RakPeer::GetSteamSocketInterface()
(inv) void                  RakPeer::SetSteamSocketInterface(ISteamNetworkingSockets*)
    struct                  RakPeerSocket::XboxConn          // 嵌套类型；DataStructures::List<XboxConn> 有 Insert
```

`RakPeerSocket` 上游不存在，但与 `RakNetSocket2` **同时出现**在同一二进制里，且
`RakPeerSocket::Send(RNS2_SendParameters*, char const*, unsigned int)` 与上游那条虚函数逐字相同 ⇒
它镜像 `RakNetSocket2` 的接口，但**派生/替换/别名三者关系未经证实**，不要瞎填继承。
另外 Steam 那条缝在 Android 上是死代码：没有 `Steam[A-Za-z]+0[0-9][0-9]` 形态的接口版本串，
593 个导入里含 "team" 的是 0 个。

### 2.3 socket 层可覆写点与加密句柄

`SocketLayerOverride` / `RNS2Type` / `SocketType` / `Replica3P2PMode` 这几个名字**上游就有**
（`Source/RakNetSocket2.h`、`Source/ReplicaManager3.h`），早前"上游没有"的印象是正则漏匹配造成的假阳性。
真正 Klei 自有的是下列加解密与句柄管理：

```
(inv) bool RakNetSocket2::IsEncryptedSocket() const
(inv) void RakNetSocket2::SetEncryptedSocket(bool)
(inv) bool RakPeerSocket::IsEncryptedSocket()
(inv) bool RakPeerSocket::IsEncryptionEnabled(SystemAddress)
(inv) bool RakPeerSocket::IsBerkleySocket()
(inv) SystemAddress RakPeerSocket::GetBoundAddress()
(inv) void RakPeerSocket::InitEncryptionHandle(SystemAddress)
(inv) void RakPeerSocket::InitEncryptionHandle(SystemAddress, char const*)
(inv) ?    RakPeerSocket::GetEncryptionHandle(SystemAddress)
(inv) void RakPeerSocket::DeinitEncryptionHandle(SystemAddress)
(inv) void RakNet::EnableEncryption(RakPeerSocket*, RakPeer*, SystemAddress)
(inv) void RakPeer::SetEncryptionKey(SystemAddress, char const*, bool)
       struct RakPeer::EncryptionKeyRequest              // 嵌套类型（List<> 的 Insert 暴露了它）
(inv) bool RakPeer::HasPendingKeyRequest() const
(inv) bool RakPeer::NewPendingKeyRequest(SystemAddress, std::string)
(inv) bool RakPeer::GetNextPendingKeyRequest(std::string&, std::string&, SystemAddress&)
(inv) void RakPeer::SetPendingKeyRequestRegion(SystemAddress, std::string)
```

## 3. `RakPeer` 其余附加成员

```
(inv) void            RakPeer::SetGame(cGameBase*)
(inv) void            RakPeer::SetNetworkManager(cNetworkManager*)
                      cNetworkManager* RakPeer::GetNetworkManager()
(inv) int             RakPeer::GetGameIndex() const
(inv) void            RakPeer::SetGameIndex(int)
(inv) void            RakPeer::PushNotificationToProducer(AddressOrGUID, unsigned char const&)
(inv) void            RakPeer::CloseConnectionWithReason(AddressOrGUID, unsigned char const&, bool)
(inv) void            RakPeer::CloseConnectionWithoutReason(AddressOrGUID, bool)
(inv) void            RakPeer::HandleConnectionCancelQueue()
(inv) void            RakPeer::SendOpenConnectionReply1(int, SystemAddress, RakPeerSocket*)
(inv) void            RakPeer::_InternalSendConnectionRequest(char const*, unsigned short, unsigned short,
                        char const*, int, PublicKey*, unsigned int, unsigned int, unsigned int,
                        unsigned int, unsigned int, RakPeerSocket*)
```

注意 `_InternalSendConnectionRequest` 的第 6 参是 `PublicKey*`、末参是 `RakPeerSocket*`；
上游同名逻辑在 `RakPeer.cpp` 内部且收 `RakNetSocket2*`。这条缝是 Klei 为了把连接请求改道到
非 Rak socket 而开的。

## 4. `SystemAddress` 与字符串助手

```
(inv) unsigned short SystemAddress::GetVPort() const
(inv) unsigned short SystemAddress::GetVPortNetworkOrder() const
(inv) void           SystemAddress::SetVPortHostOrder(unsigned short)
(inv) void           SystemAddress::SetVPortNetworkOrder(unsigned short)
(inv) unsigned int   SystemAddress::IPToHostOrderUint32() const
(inv) unsigned int   SystemAddress::IPToNetworkOrderUint32() const
```

"vport"（虚拟端口）+ `NonNumericHostString(const char*)`（主机名字符串支持）是 Klei 为多 shard /
移动网络加的寻址层；上游 `SystemAddress` 只有 IP + debugPort + systemIndex。

```
              RakStringF::RakStringF(char const*, ...)
              RakStringF::RakStringF(unsigned char const*, ...)
```

`RakStringF` 上游无此类，但其两个构造签名与上游 `RakString(const char*, ...)` /
`RakString(const unsigned char*, ...)` 一模一样 ⇒ 是一个克隆出来的变体（命名暗示与格式化/编码有关）。
用途未证实。

## 5. ReplicaManager3 一族（帧化改造）

符号侧新增的方法与 §1 表格里 r1 报告记录的行为改造完全对上 —— 两份独立证据互证
"数据布局未动、方法面/Update 被改"。

```
(inv) void Replica3::OnUserReplicaPostSerializeTick()          // 虚函数，vtable slot 22
(inv) void Connection_RM3::CheckSendInitialDownloadStarted(PRO const&, RakPeerInterface*, unsigned char)
(inv) void Connection_RM3::CheckSendInitialDownloadComplete(PRO const&, RakPeerInterface*, unsigned char)
(inv) void Connection_RM3::CheckSendFrameStarted(PRO const&, RakPeerInterface*, unsigned char, bool)
(inv) void Connection_RM3::CheckSendFrameComplete(PRO const&, RakPeerInterface*, unsigned char)
(inv) void Connection_RM3::SerializeMessageHeader(BitStream&, unsigned char, unsigned char) const
(inv) void ReplicaManager3::OnDestruction(Packet*, unsigned char*, int, RakNetGUID, unsigned char, unsigned char)
(inv) void ReplicaManager3::OnFramePacket(Packet*, unsigned char*, int, RakNetGUID,
                                           unsigned char, unsigned char, unsigned long, bool)
(inv) void ReplicaManager3::SetBucketCount(unsigned short)
(inv) void ReplicaManager3::SetFrameDeserializeInterval(unsigned long)
(inv) void ReplicaManager3::SetNetworkTickStartTime(unsigned long)
(inv) bool ReplicaManager3::ShouldContinueProcessingPackets(unsigned char)
```

对应的日志串（macOS 二进制里可见，上游没有）：
`[RakNet] ReplicaManager3::OnConstruction: … frame refused [total refused: %u]`、
`RakPeer: truncated ID_CONNECTION_REQUEST_ACCEPTED (%u bytes); connection not completed`、
`[RakNet] DirectoryDeltaTransfer refused a path from the sender: %s`、
`[RakNet] FileListTransfer::DecodeSetHeader: refused set %u …` —— 一整套配额/截断拒绝计数器，
是"fork 而非原版"最直接的证据。

## 6. 零散项

```
(inv) void RakNet::NetworkIDManager::SetLocalRange(unsigned long, unsigned long)
```

另有几条只在字符串里出现、没进上面统计的 Klei 痕迹：
`FileListTransfer::SendIRIToAddress(SystemAddress, unsigned short)` + `SendIRIToAddressCB(...)`、
`NatPunchthroughDebugInterface_Printf(...)`、`_DLMallocMMap/_DLMallocDirectMMap/_DLMallocMUnmap`
（namespace RakNet 内的 mmap 分配器）、`LocklessUint32_t`（上游 `LocklessTypes.h` 已有，非 Klei）。

## 7. 被裁掉的东西（不能当版本证据）

以下上游 ID / 功能在 DST 里整体消失，属功能裁剪而非版本差：Xbox 360 voice / network room、
`TeamBalancer SetTeam`、NAT group punchthrough、Router2 mini-punch & reply-to、MyProject、
`FCM2UpdateUserContext`（仅 PC/macOS 侧如此，见 §1.1）。

## 8. 还缺什么，怎么补

| 缺口 | 补法 |
|---|---|
| 全部返回类型 | 反编译对应函数看返回值寄存器/是否无返回；`GetVPort`、`IsEOSSocket` 这类是平凡函数，成本很低 |
| 全部函数体 | 逐个反编译；`ReplicaManager3::Update` 的重写已在 r1 报告里描述过一半 |
| `RakPeerSocket` 与 `RakNetSocket2` 的真实关系 | 读 `RakPeerSocket` ctor 的 vtable store 与首个基类 ctor 调用 |
| ~~`Replica3` 删除集中"三选二"那一项~~ | **已闭合**（§1.5）：删的是 `SerializeDestruction` + `DeserializeDestruction`，slot 17 = `QueryActionOnPopConnection`；证据是派生类 vtable 的追加位与纯虚一一对应 |
| ~~x64 侧 Replica3 是否真的没有 `BroadcastDestruction`~~ | **已闭合**（§1.5「平台到底分不分叉」）：两侧都是 39 槽、纯度串相同，slot 38 就是 `BroadcastDestruction`；x64 派生类尾部那个同名空体桩是重名符号假象 |
| MSVC vftable 的绝对索引 | Windows 侧只核到"`SerializeMessageHeader` 紧邻 `GetConstructedReplicas`、到 `SendSerialize` 距离 10 槽"这一不变量；MSVC 的 vftable 前导布局与 Itanium 不同，要对绝对槽号得先确定 dtor/RTTI 前置项排布 |
| `Connection_RM3` 尾成员语义 | i386 上 +4 B、arm64/x64 上表现为一个 u64；仍无名无用途 |
| `ReplicaManager3` 的 arm64/x64 布局 | `types_android_2.3.1.hpp` 里那份重建自相矛盾（`pluginBase[16]` 对上 `PluginInterface2` 实为 24 B），不能直接用；需从 RM3 ctor 重新量 |
| PC/macOS 侧是否与 Android 同源代码 | 已在 §1.1/§1.5 部分回答：枚举槽证明**不同源**；RM3 补丁函数三平台都在，说明主体同源 |