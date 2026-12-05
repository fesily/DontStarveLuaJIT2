# 上游出处

| 项 | 值 |
|---|---|
| 仓库 | `facebookarchive/RakNet`（RakNet 唯一公开可得快照） |
| commit | `1a169895a900c9fc4841c556e16514182b75faf8`（2015-02-28T00:14:04Z） |
| `Source/RakNetVersion.h` | `RAKNET_VERSION "4.081"` / `RAKNET_DATE "5/28/2014"` / `RAKNET_PROTOCOL_VERSION 6` |
| 版权 | Copyright (c) 2014, Oculus VR, Inc.（BSD + 专利授权附加条款） |

## 为什么是这一份

DST 的 RakNet 是 Klei vendor 进 `foreign/build/raknet/` 的 fork（构建机绝对路径
`/Users/build/jenkins/workspace/DST_BuildGame_OSX/foreign/build/raknet/...` 烧进了
`__FILE__`/assert 串），所以"什么版本"只能答**上游基线**。三条独立通道都指向 4.081：

1. **编译单元路径覆盖率**：DST macOS r763928 里出现 33 条 raknet TU 路径，Android 2.3.1 里 26 条；
   两批在本树的 `Source/` 与 `DependentExtensions/Lobby2/` 下**全部命中，缺失 0**，相对路径一致
   （含 `DS_Map.h`/`DS_List.h`/`DS_MemoryPool.h`/`DS_RangeList.h`/`DS_OrderedList.h`/`DS_Hash.h`/
   `DS_ThreadsafeAllocatingQueue.h` 这批 `DS_` 前缀——那是 RakNet 上游自己的命名，不是厂商改名）。
2. **API 面**：Android 2.3.1 符号表里 3728 个 `namespace RakNet` 符号，其中 **3652 个**的
   `RakNet::<类>::<成员>` token 能在本树里按名字找到（98.0%）。
3. **数据布局**：本仓 `docs/superpowers/type-recovery/raknet-review-r1-replica3.md` 已逐字段核过
   `Replica3`(344=0x158)、`SerializeParameters`(328)、`DeserializeParameters`(292)、
   `LastSerializationResultBS`(280)、`PRO`(16)、`BitStream`(276=0x114)，全部与本树一致。

公开的 RakNet 只有这一份快照 ⇒ 能夹到"4.081 这条线"，钉不到更细的 patch 号。

## 本地化改动

只做了一处：**CRLF → LF**。上游 tarball 里 `Source/**` 全是 CRLF，仓库 `.gitattributes` 为
`* text=auto eol=lf`（`.h`/`.cpp` 另有显式 `text eol=lf`），提交前统一转 LF。
除换行外没有任何字节改动，因此复核要用 `diff -r --strip-trailing-cr`。

一个继承自上游的编码坑：`Source/TCPInterface.cpp` 在偏移 26071 与 29710 处各有一个 `0x92`
（Windows-1252 右单引号，落在注释里），整文件不是合法 UTF-8。git / grep / 部分 diff 工具会因此把它当二进制，
`klei` 那套抽取脚本读它时要 `errors='ignore'`。上游 tarball 里就是这样，不是本地转换引入的。

## 有意不包含

| 排除项 | 原因 |
|---|---|
| `Help/`（24 MB doxygen HTML） | 纯文档 |
| `Samples/`、各 `*.sln`、`RakNet_IOS_XCode/`、`Lib/`、`CmakeIncludes/`、根 `CMakeLists.txt` | SDK 示例与工程文件；本树目标是只读参照，不参与构建 |
| `DependentExtensions/` 下除 Lobby2 外的子目录 | Autopatcher/DXTCompressor/GFx3/IrrlichtDemo/Marmalade/MySQLInterface/Ogre/Rackspace/SQLite3/Swig/XML/bzip2/jansson/jpeg/miniupnpc/openssl/portaudio/speex — DST 均未编入 |
| `DependentExtensions/Lobby2/{LibVoice,PGSQL,Rooms,Steam}/` | 二进制只引用了 `Lobby2/Lobby2Message.{cpp,h}` |
| Epic Online Services / Steamworks / Xbox SDK | 按要求只做头文件接缝，见 `klei/RakNetKleiPlatform.hpp` |

## 已知与本树的偏差

见 `KLEI_DELTA.md`。摘要：枚举槽一处改名差异（PC/macOS 仍是 `ID_RESERVED_2`）、
Replica3 虚表新增/重排、`Connection_RM3` +4 B、`ReplicaManager3` +28 B 且 `Update` 重写、
以及 68 条 Klei 自有 API（EOS / Steam / Xbox socket 后端、加密句柄、vport、RM3 帧化）。