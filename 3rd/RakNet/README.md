# 3rd/RakNet — DST 引擎所用 RakNet（上游 4.081 基线 + Klei 魔改清单）

游戏传输层的参照源码树。**上游部分逐字保留**，Klei 的改动以清单形式给出，不改动上游文件。

## 目录

| 路径 | 内容 |
|---|---|
| `Source/` | RakNet 4.081 `Source/`，逐字未改（仅按仓库规则转成 LF） |
| `DependentExtensions/Lobby2/` | Lobby2 插件顶层文件（DST 编入了 `Lobby2Message.cpp/.h`）；跳过 LibVoice/PGSQL/Rooms/Steam 子目录 |
| `LICENSE` / `PATENTS` | Oculus VR BSD 授权原文，必须随源码分发 |
| `UPSTREAM.md` | 上游出处、版本常量、裁剪说明、与二进制的对齐验证 |
| `KLEI_DELTA.md` | **魔改清单 · Android 侧**（符号抽取）：结构/ABI 影响项 + 68 条附加 API，逐条带符号证据 |
| `KLEI_DELTA_PC.md` | **魔改清单 · PC/Linux/macOS 侧**：加固层、RM3 埋点、两族 vendor 快照判据；说明为何该侧拿不到 API 面 |
| `klei/evidence/android_2.3.1_raknet_symbols.tsv` | Android 全部 3728 个 `namespace RakNet` 符号 + 上游/Klei 判定 |
| `klei/evidence/macos_r763928_raknet_symbols.tsv` | macOS r763928 的 55 个存活符号（全为模板实例化；表头写明"缺席不是证据"） |
| `klei/evidence/raknet_strings_{android,macos,linux}.txt` | 各平台 RakNet 内部字符串全集，用于跨平台分布对比 |
| `klei/RakNetKleiPlatform.hpp` | 平台后端接缝的纯头文件前向声明（EOS/Steamworks/DST 类型保持不透明） |

## 用法

两份清单先读哪份看目标平台：查 PC/服务器行为读 `KLEI_DELTA_PC.md`，查移动端或要完整 API 名读 `KLEI_DELTA.md`。
两边**结论不同步是正常现象**，不是笔误——见 `KLEI_DELTA_PC.md` §2/§3.1。

无论读哪份，都不要拿 `Source/` 当"原版"直接下结论：本仓 `docs/superpowers/type-recovery/raknet-review-*.md`
就吃过这个亏——数据布局与 4.081 一致，但虚表和方法面被改过。

重新对上游做 diff：

```sh
curl -sL https://codeload.github.com/facebookarchive/RakNet/tar.gz/1a169895a900c9fc4841c556e16514182b75faf8 \
  | tar xz --strip-components=1 -C /tmp/up RakNet-*/Source
# 上游 tarball 是 CRLF，本地已按 .gitattributes 转 LF，所以必须忽略行尾差
diff -r --strip-trailing-cr /tmp/up/Source 3rd/RakNet/Source    # 期望为空
```

## 许可

`LICENSE` + `PATENTS`（Copyright (c) 2014, Oculus VR, Inc.）。BSD-style，含专利授权附加条款；再分发需保留两者。