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

### 1.3 虚表：哪些真被改了（arm64 侧已逐个核过槽序）

用 `types_android_2.3.1.hpp` 记录的虚函数顺序对比本树 `Source/*.h` 的声明序：

| 类 | 结论 | 证据 |
|---|---|---|
| `PluginInterface2` | **未改** | 上游 17 项（dtor + 16）与恢复库槽序逐项同名同序：`~PI2, OnAttach, OnDetach, Update, OnReceive, OnRakPeerStartup, OnRakPeerShutdown, OnClosedConnection, OnNewConnection, OnFailedConnectionAttempt, UsesReliabilityLayer, OnDirectSocketSend, OnDirectSocketReceive, OnReliabilityLayerNotification, OnInternalPacket, OnAck, OnPushBackPacket`；`_ZTVN6RakNet16PluginInterface2E @0xed9cf0` |
| `NetworkIDObject` | **未改** | 上游 7 项与恢复库逐项同名同序；`_ZTVN6RakNet15NetworkIDObjectE @0xed95d0` |
| `RPC4` | **未改**（i386 侧） | r3：18 槽 = 17 虚函数 + D1/D0 双槽 + 2 个 0 终止，`_ZTV` @0x45b568 |
| `Connection_RM3` | **插了一个虚函数** | 上游槽 3 之后插入 `SerializeMessageHeader(BitStream&, unsigned char, unsigned char) const`（`_ZNK6RakNet14Connection_RM322SerializeMessageHeaderERNS_9BitStreamEhh @0xa57248`），**其后每个虚函数整体后移一位**：`SerializeOnDownloadStarted` 从上游槽 4 变槽 5，依此类推。上游根本没有这个方法名 |
| `Replica3` | **加了新虚函数**，完整槽序仅 i386 侧量过 | `_ZN6RakNet8Replica330OnUserReplicaPostSerializeTickEv` 在 `types_android_2.2.1.hpp:1679`(@0x896d10) 与 2.3.1 里都在，且 DST 侧 `cNetworkComponent`(@0x7e628c)、`cNetworkClientObject2`(@0x93b3a0) 各自 override ⇒ 端到端接上了。但 2.3.1 恢复库把 `Replica3` 当纯数据 struct 建模，**没有枚举它的虚表**；40 槽 vs 45 槽、`OnPoppedConnection` 移位这些只在 r1 的 i386 构建上有据 |

注意 `Connection_RM3` 那条与 r1 冲突：r1（更旧的 i386 构建）写的是"虚表 16 槽 = 原版数量 ✓，无新增虚函数"。
合理解释是 `SerializeMessageHeader` 属于后续版本才加的补丁，与 §1.1 的平台分叉同源。
按现有证据取**新版本为准**。

### 1.4 一段丢失的历史

`raknet-review.md` 记着 2026-08-10 曾把那三处魔改回写进当时的 `3rd/RakNet/Source/ReplicaManager3.h/.cpp`
（`UNKNOWN_0x29C` / `UNKNOWN_0x1C/24/2C/34` 等命名）。那份工作副本从未入库（`.gitignore` 一直排除 `3rd/RakNet/`），
现在磁盘上也不存在了。本树是重新 vendor 的**纯上游**，所以那些回写没有留下来——要复现得照本节重做。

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
| `Replica3` 40 槽虚表的完整顺序 | r1 报告给了 slot 18/20/21/22/23/25 的定位，补齐剩余槽需扫 vtable 内存 |
| `ReplicaManager3` +28 B 三个字段的语义 | r1 报告标为未解；需追 `SetAsleep`/`SetAwakeForConnection`/`GetEntitiesAwake` |
| PC/macOS 侧是否与 Android 同源代码 | 两平台各跑一遍 §0 的抽取，对比 verdict 集合；macOS 因 strip 只能拿到 ~55 条模板符号，覆盖不足 |