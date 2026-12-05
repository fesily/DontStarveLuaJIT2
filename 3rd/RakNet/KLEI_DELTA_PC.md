# Klei 魔改清单 —— PC / Linux / macOS 侧

与 `KLEI_DELTA.md`（Android 2.3.1 符号抽取版）配套。**同一棵上游树**，不同的平台证据面。

先说结论：**PC(Windows) / Linux / macOS 共用同一份 Klei vendor 快照，Android 是另一份、且更新。**
判据见 §2。

---

## 1. 为什么这份清单不如 Android 那份细

| 程序 | 函数总数 | 有名函数 | 名字含 `RakNet` 的函数 | mangled `…6RakNet…` 串 | raknet TU 路径 |
|---|---|---|---|---|---|
| `libDontStarve.so` (Android 2.3.1) | 45083 | 37919 | 62（扁平名，见下） | **3728** | 26 |
| `macos_dontstarve_steam_x64_r763928` | 26601 | 2027 | 0 | **55** | 33 |
| `linux_dontstarve_steam_x64_r759671` | 14230 | 1493 | 0 | 0 | 19 |
| `dontstarve_steam_x64_r759671.exe` | 16640 | 7415 | 1 | 0 | 0 |
| `dontstarve_steam_x64_r756039.exe` | 18759 | 7434 | 1 | 0 | 0 |

macOS 那 55 个存活符号**全是模板实例化 / guard 变量 / `Lunar<>` 绑定**，一条 RakNet 成员函数或自由函数都没有
（明细 `evidence/macos_r763928_raknet_symbols.tsv`，判定列 55/55 = upstream）。Windows 构建连 raknet 字符串都为 0。

所以 PC 侧**不能**做 API 面 diff。两个必须记住的陷阱：

- `find_functions --name-pattern RakNet` 在 Android 上同样只返回 62 条——Ghidra 显示的是去掉命名空间的扁平名
  （`BitStream`、`~ReliabilityLayer`），别据此判断"没编进来"。真正的通道是 mangled 串本身。
- **缺席不是证据**。PC 侧看不到 EOS/Xbox 符号，可能只是被 strip，也可能真没有——§3 给了能区分的旁证。

## 2. 两族 vendor 快照的判据

### 2.1 枚举改名槽（决定性）

`MessageIdentifiers.h` 里上游把某个 `ID_RESERVED_*` 槽改名为 `ID_FCM2_UPDATE_USER_CONTEXT`；改名单向发生，
所以未改名者更旧。四个程序逐一查过：

| 程序 | 该槽 | 终止符 |
|---|---|---|
| `libDontStarve.so` (Android 2.3.1) | **`ID_FCM2_UPDATE_USER_CONTEXT`** | `ID_PACKET_ENUM_SIZE` |
| `macos_…_r763928` | `ID_RESERVED_2` | `ID_PACKET_ENUM_SIZE` |
| `linux_…_r759671` | `ID_RESERVED_2` | `ID_PACKET_ENUM_SIZE` |
| `dontstarve_steam_x64_r759671.exe` | `ID_RESERVED_2` | `ID_PACKET_ENUM_SIZE` |

⇒ **整个 PC/Linux 家族一致偏旧，只有移动端前进了一步。**
macOS 侧另做过逐字节复核（偏移 5753178：`…ID_NAT_RESPOND_BOUND_ADDRESSES\0ID_RESERVED_2\0ID_RESERVED_3\0…`，
且 `ID_FCM2_UPDATE_USER_CONTEXT` 在全镜像出现 0 次）。

### 2.2 构建出处不同源

| 平台 | `__FILE__` 前缀 |
|---|---|
| macOS / Windows | `/Users/build/jenkins/workspace/DST_BuildGame_OSX/foreign/build/raknet/…` |
| Linux | `../foreign/build/raknet/…`（相对路径，CI 内） |
| **Android** | `/Users/julesm/DoNotStarveTogether/android/app/src/main/[cpp/../]foreign/build/raknet/…` |

Android 的 raknet 是从**某台个人 Mac 上的工作副本**编出来的，源码根在 `android/app/src/main/` 下，
和 Jenkins 那条线不是同一个 checkout。这和 §2.1 互相印证。

## 3. PC 侧可观察到的 Klei 改动

下面每条都标了证据强度。**S** = 字符串直接命中；**D** = 来自本仓已有的逐字段核对报告
（`docs/superpowers/type-recovery/raknet-review-r1..r5.md`，对照对象正是 4.081 这棵树）；
**A** = 只在 Android 符号表里见过、PC 侧无法证实。

### 3.1 反篡改加固层（S，PC ∩ Linux 全有；**Android 完全没有**）

一整套配额 / 截断拒绝计数器，格式统一带 `[total refused: %u]`：

```
[RakNet] ReplicaManager3::OnConstruction: %u construct + %u destruct records need %llu bits, %u present; frame refused [total refused: %u]
[RakNet] ReplicaManager3::OnConstruction: truncated construction record %u of %u; rest of frame dropped [total refused: %u]
[RakNet] ReplicaManager3::OnConstruction: record %u of %u declares %u payload bits, %u present; rest of frame dropped [total refused: %u]
[RakNet] ReplicaManager3::OnConstruction: truncated destruction record %u of %u; rest of frame dropped [total refused: %u]
[RakNet] ReplicaManager3::OnFramePacket: serialize record consumed no input; rest of frame dropped [total refused: %u]
[RakNet] ReplicaManager3::OnSerialize:    record for %llu declares %u payload bits, %u present; rest of frame dropped [total refused: %u]
[RakNet] RakPeer: truncated ID_NEW_INCOMING_CONNECTION (%u bytes); address and ping state not committed [total refused: %u]
[RakNet] RakPeer: truncated ID_CONNECTION_REQUEST_ACCEPTED (%u bytes); connection not completed [total refused: %u]
[RakNet] FileListTransfer::DecodeSetHeader:  refused set %u - count %u, total %u [total refused: %u]
[RakNet] FileListTransfer::OnReferencePush:  set %u over budget - %llu + %u > %u [total refused: %u]
[RakNet] DirectoryDeltaTransfer output directory too long, download refused
[RakNet] DirectoryDeltaTransfer refused a path from the sender: %s
[RakNet] DirectoryDeltaTransfer download %hu discarded: sender used an unsafe path
FileList::DeleteFiles: unlink (%s) failed.
```

`ReplicaManager3::OnFramePacket` / `OnConstruction` / `OnSerialize` 这几个名字在 Android 符号表里也是
Klei 自有（`KLEI_DELTA.md` §5），两份独立证据互证 RM3 被帧化改造过。

Android 侧这一组只有 `[RakNet] %s`（日志包装器），没有任何 `refused/total refused` 串 ⇒
**加固层是 PC/Linux 后加的，移动分支还没跟上**，方向和 §2.1 相反。也就是说移动端不是"整体更新"，
而是**两条线各自往不同方向长**：移动端领先于枚举改名，PC 端领先于加固层。

### 3.2 RM3 埋点标签（S，仅 PC/Linux）

```
ReplicaManager3::Update::AutoConstructByQuery
ReplicaManager3::Update::OnUserReplicaPreSerializeTick
ReplicaManager3::Update::SendSerializeIfChanged Loop
ReplicaManager3::Update::OnUserReplicaPostSerializeTick
```

这四条是 r1 报告用来定位 `Replica3` vtable slot 21/22 的依据。其中
`OnUserReplicaPostSerializeTick` 在 Android 符号表里也作为真实虚函数存在（`Replica3::OnUserReplicaPostSerializeTick()`），
⇒ 该虚函数**跨平台都在**，而埋点字符串只在 PC/Linux。

### 3.3 `RakPeerSocket` 的跨平台印证（S）

```
RakPeerSocket::Send failed to have correct socket/connection.
RakPeerSocket::GetBoundAddress failed to have correct socket.
```

macOS 与 Linux 都有。Android 符号表里 `RakNet::RakPeerSocket::*` 有 42 个符号、且上游树里 grep 不到
`RakPeerSocket` 这个名字 ⇒ **`RakPeerSocket` 确凿是 Klei 自有的类名**，不依赖任何单平台的符号残留。
它与 `RakNetSocket2` 的派生关系仍未证实（见 `KLEI_DELTA.md` §2.2）。

### 3.4 TU 覆盖（S）

macOS 33 条、Linux 19 条 raknet TU 路径，在本树 `Source/` + `DependentExtensions/Lobby2/` 下**全部命中**。
macOS 比 Android 多出的：`DS_Hash.h`、`DS_List.h`、`DS_OrderedList.h`、`DS_ThreadsafeAllocatingQueue.h`、
`PacketLogger.cpp`、`_FindFirst.cpp`、`TCPInterface.h`、`ThreadPool.h`、`RakNetSmartPtr.h`、`ReliabilityLayer.h`、
`Lobby2Message.h`——差异属 assert/编译单元取舍，不指示版本。

### 3.5 平台后端（A → PC 侧倾向"没有"）

| | Android | macOS | Linux |
|---|---|---|---|
| `EOS_*` / `Epic*` 串 | **116** | 0 | 0 |
| `Steam[A-Za-z]+0[0-9][0-9]` 接口串 | 0 | 8（含 `SteamNetworking006`） | 8（同） |
| `SteamNetworkingSockets0xx` | 无 | **无** | **无** |

- **EOS 只在移动端**：Android 有 116 条 Epic 相关串 + 25+ 个 `EOS_*` 导入；PC/Linux 为 0。
  但 PC 二进制被 strip，这条只能算倾向性证据（见 §1 的"缺席不是证据"）。
- **`RakPeer::SetSteamSocketInterface(ISteamNetworkingSockets*)` 这条缝在任何平台都没被实例化**：
  三个平台请求的都是老 P2P 接口 `SteamNetworking006`，没有 `SteamNetworkingSockets0xx` 版本串。
  这与本仓既有结论（Steam 只做身份/大厅/好友/punchthrough，不做传输）一致。

## 4. PC 侧无法回答的问题

| 问题 | 缺什么 | 怎么才能答 |
|---|---|---|
| PC 侧是否也有 EOS / Xbox socket 后端 | 符号被 strip | 反编译 `RakPeer` ctor 看是否引用 EOS 导入；或在 Windows 构建上找 EOS SDK 的 PE 依赖 |
| PC 侧 68 条 Klei API 里哪些真的存在 | 同上 | 需要一份保留 symtab 的 PC 构建，或用签名匹配把 Android 名字投射过来 |
| `RakPeerSocket` 的继承关系 | 三平台都缺 | 读其 ctor 的 vtable store 与首个基类 ctor 调用 |
| `ReplicaManager3` +28 B 三个字段语义 | r1 报告标为未解 | 追 `SetAsleep`/`SetAwakeForConnection`/`GetEntitiesAwake` |

## 5. 复核命令

```sh
cd 3rd/RakNet/klei/evidence
# 各平台 RakNet 内部字符串全集（期望 android=45 macos=71 linux=55）
wc -l raknet_strings_{android,macos,linux}.txt
# 加固层的平台分布（期望只命中 macos 与 linux，android 落空）
grep -l 'total refused' raknet_strings_*.txt
# 符号证据表的数据行数（首列是 # 注释、第二行列名，都要排除；期望 android=3728 macos=55）
for f in *_raknet_symbols.tsv; do printf '%-42s %s\n' "$f" "$(grep -v '^#' "$f" | tail -n +2 | wc -l | tr -d ' ')"; done
```

已知噪声：Ghidra 的 defined-string 边界偶尔会把相邻字面量并成一条，
`raknet_strings_linux.txt` 里的 `UNASSIGNED_SYSTEUNASSIGNED_RAKNE…` 与 `https://lobby-v2[RakNet] %s` 就是这种粘连，
不是二进制里真有那个串。