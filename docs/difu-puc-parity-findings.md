# 地府 mod（workshop-3774422345）PUC 5.1 一致性差异调查

日期：2026-12-30

> **探针层风险提示（2026-12-30 补充）**：本文档第 3 节中关于壳内部调用顺序、`debug.getregistry()` 读取键、`string.dump`/`require` 调用轨迹以及 stock 环境注入实验的大部分观测，来自加载在游戏内的 Lua 探针 mod（`aa_probehook`，priority 1e40，先于地府加载），使用了 `debug.sethook`、全局函数 wrapper 和 registry/table 代理。这些 Lua 层探针本身可能被壳检测或影响壳的证据收集：实测更重的 debug hook 曾使 tag 从 `cx:runtime/evidence_conflict` 变为 `cx:runtime/collection_failed`；包装 `string.dump` / `loadstring` 会分别触发 `cx:w/sd` / `cx:s0111`。因此第 3 节的内部轨迹只能作为待验证假设，不能当作无扰动事实。
>
> 不受此风险影响、或风险较小的结论：
> - 无任何 probe mod 的干净运行结果（LuaJIT 触发 `cx:runtime/evidence_conflict`；原版 PUC 正常加载并生成世界；`lua_vm_type=game` 正常进入 `modworldgenmain0.lua` / `modmain0.lua`）。
> - 独立运行的 `aa_envprobe` 行为探针结果（该运行不加载地府壳，直接对比 stock PUC 与 LuaJIT 的 VM 行为）。
> - `3rd/luajit` 更新、构建与 `string.dump`/`loadstring` 二进制行为对比（可直接重复验证）。
> - `require` 错误文本差异（探针只在壳运行前直接调用并打印，没有包装 require）。
>
> 后续定位壳触发点应改为 C/VM 层或 gdb 侧观测，并用**不带 probe mod 的干净 harness**做最终验收。

## 1. 范围与环境

- 游戏：DST Linux dedicated server build 770015（WSL2）。
- 目标 mod：地府 `workshop-3774422345` v1.45。
- 项目：`dontstarveluajit2`，工作区 `Mod/` 使用已构建的 `libInjector.so`、`plugin_core_vm.so` 与 `Mod/deps/liblua51DS.so`；`3.7.1` 上游提交尚未合入当前工作区（本地工作区有用户原有的 `Mod/modinfo.lua`、签名 JSON 等改动，本轮未修改）。
- LuaJIT 子模块更新：`3rd/luajit` 从 `31f80666`（detached）快进到 `origin/dontstarve` `fa097df4`（本地 `dontstarve` 分支，共 23 个提交）。其中与 PUC 一致性相关的主要提交包括：
  - `8ba139bd` fix(lex): keep EOF retries on the Lua 5.1 text path
  - `a396802f` fix(strfmt): match Lua 5.1 string argument checks and byte formatting
  - `8a81841f` refactor(strfmt): isolate Lua 5.1 quoting behind LUA_COMPAT_STRFMT
  - `b376687c` compat51: register math.mod in luaopen_math and restore table.setn errors
  - `3af6c322` compat51: match %g and %G as literals in string patterns
  - `7eb71330` / `b4587825` compat51 min/max and pattern fixes
  - `bdd035d1` compat51: restore implicit arg semantics and compute arg.n from the VM frame
  - `0277e826` / `1b93010b` native table.remove and compat51 test registration
  - `72c386f9` math: per-VM host random source (API，默认不改变 PRNG 序列)
- 更新后重建 `RelWithDebInfo` 的 `luajit-5.1` / `luajit-5.1-arenagc`；构建产物暂存到 `Mod/deps/liblua51DS.so`、`Mod/deps/liblua51DS_gengc.so` 用于隔离 harness 复测（原文件备份在 `/tmp/liblua51DS_old.so`）。
- 原版对照：`DS_LUAJIT_FORCE_DISABLE_VM=1`。另外验证了强制加载 `workshop-3444078585`（DontStarveLuaJit2）的原版路径，以及 `lua_vm_type=game` 路径。

## 2. 当前复现结论

### LuaJIT VM

```text
Mod: workshop-3774422345 (地府) Loading modworldgenmain.lua
cx:runtime/evidence_conflict
MOD ERROR: ... Error loading mod!
[string "../mods/.../modworldgenmain.lua"]:1: attempt to call local 'f' (a nil value)
```

之后服务端退出码 `-11` 是 mod 加载失败后的下游现象。更新 LuaJIT 到 `fa097df4` 后仍复现同一 `cx:runtime/evidence_conflict`。

### 原版 PUC 5.1

- `modimport: ../mods/.../modworldgenmain0.lua`
- `modimport: ../mods/.../modmain0.lua`
- 全部 `main/*`、prefab 注册完成，`World generated on build 770015`，退出码 0。
- 在 stock（PUC）下同时强制启用 `workshop-3444078585`，地府同样成功加载。
- `lua_vm_type=game` 实测也能进入 `modworldgenmain0.lua` / `modmain0.lua`（日志同时显示 Mod 配置目标仍为 jit，实际使用 `LuaVmType=game` 配置时需确保 modoverrides 中显式指定 `game`）。

## 3. 壳（Chilla）行为与已定位的检测点

### 3.1 壳的运行时探测顺序

在 `modworldgenmain.lua` 中，壳在解密/导入 `modworldgenmain0.lua` 前先做运行时环境校验。通过探针 hook 记录的调用顺序：

```text
string.dump(第 1 个 Lua canary 函数)
debug.getregistry()
pcall(require, "jit")
pcall(require, "ffi")
pcall(require, "io2")
判定成功 -> 打印 modimport 信息并继续 modimport0.lua
判定失败 -> 打印 cx:runtime/evidence_conflict，随后故意触发 nil 调用
```

- 第 1 次 `string.dump` 结果（227 字节，源 `../mods/difu/modworldgenmain.lua`，头部 `1b4c75615100...`）在 stock 与 LuaJIT 下 **hex 完全一致**。
- stock 下 `string.dump` 的第二个 canary（331 字节）在 LuaJIT 路径未到达，因为 LuaJIT 在第 1 个 dump 之后的校验阶段已进入冲突分支。

### 3.2 C 函数完整性校验

- stock 下把 `GLOBAL.string.dump` 替换为行为等价的 Lua wrapper，壳输出 `cx:w/sd` 并失败。
- stock 下把 `GLOBAL.loadstring` 替换为行为等价的 Lua wrapper，壳输出 `cx:s0111`；换成另一个 C 函数则不会出现该 tag，但后续调用结果类型会失败。
- 说明壳会检查关键函数的 C 函数身份/不可 dump 性；不能用 Lua wrapper 做伪装。

### 3.3 `debug.getregistry()` 读取的键

在 stock 下用返回代理表的 `debug.getregistry()` 探针记录到壳读取：

```text
reg.jit
reg._LOADED
_LOADED.jit
reg._PRELOAD
reg.ffi
_LOADED.ffi
reg.io2
_LOADED.io2
_LOADED.jit / _LOADED.ffi / _LOADED.io2
_PRELOAD.jit / _PRELOAD.ffi / _PRELOAD.io2
```

- stock：`reg.jit/reg.ffi/reg.io2 == nil`，`_LOADED.jit/ffi/io2 == nil`，`reg._PRELOAD == nil`（因此不读取 `_PRELOAD.*`）。
- LuaJIT：`reg.jit/reg.ffi/reg.io2 == nil`，`_LOADED.jit/ffi/io2 == nil`，但 `reg._PRELOAD` 是 table（与 `package.preload` 同一个表），其 `_PRELOAD.jit/ffi/io2` 也为 nil（已被 `luajit_surface.lua` 清理）。
- 在 stock 下人为设置 `reg._PRELOAD = package.preload`（以及此前尝试的 `_PRELOAD={}`、`IO2FILE*` 克隆、`reg[2]=3`）后，壳仍能进入 `modimport0.lua`。因此 **仅补齐 registry 额外键本身不足以触发冲突**。

### 3.4 `require()` 结果差异

`require("jit"/"ffi"/"io2")` 在 stock 与 LuaJIT 下都失败，但错误文本不同：

- stock（PUC + 同一批 mod 加载）：长度 510 字节，只列出 DST 的 mod/script 搜索路径（`scripts/`, `scriptlibs/`, 以及 mod 的 `scripts/...`）。
- LuaJIT：长度 622 字节，额外包含 LuaJIT 默认的 C 模块搜索路径：

```text
no file './jit.so'
no file '/usr/local/lib/lua/5.1/jit.so'
no file '/usr/local/lib/lua/5.1/loadall.so'
```

（`ffi` / `io2` 同理。）

这是当前已定位的、壳显式调用的观测面差异中唯一在值/文本上确实不同的项；是否壳直接比较该错误文本、还是通过 `package.cpath` / `package.loaders` 判定，仍需下一步确认。

### 3.5 壳在冲突前实际调用的库函数（Lua 层 hook，需 C 层复核）

通过 Lua `debug.sethook` 记录到的冲突前调用（去重、按首次出现顺序；受上述探针层风险影响）：

```text
string.len, string.byte, math.floor, rawget, table.remove, select, unpack,
type, ipairs, pcall, debug.getregistry, setmetatable, debug.getinfo, error,
require, string.gsub, string.gmatch, kleiloadlua, tostring, toarray,
string.format, table.insert, Sim.LuaPrint
```

- `debug.getinfo` 的调用中，已观察到的是 `scripts/strict.lua` 的 `debug.getinfo(2, "S").what`（严格全局读检查），不是壳自己的字段对比。
- 冲突前未观察到 `math.log` / `math.random` / `debug.getlocal` / `loadstring` 的直接调用（`math.random` 在 stock 成功路径中出现在 `modimport0.lua` 之后）。
- 库调用之外，壳仍会触发 strict.lua 对未声明全局（如 `jit`、`ffi`、`io2`）的报错并通过 pcall 捕获。

## 4. 更新后仍存在的 PUC 5.1 语义差异（实测）

探针输出文件：stock `/tmp/dp_stock.txt`，LuaJIT `/tmp/dp_jit.txt`（同 probe mod `aa_envprobe`，无地址/随机值归一化前先按原样对比）。

### 4.1 明确仍不一致（本轮已全部修复，见 §8）

| 观测面 | stock PUC 5.1 | LuaJIT (fa097df4 掩码环境) |
|---|---|---|
| `math.log(8, 2)` | `2.0794415416798`（忽略 base，只做自然对数） | `3`（支持 base） |
| `math.log(8, 10)` | `2.0794415416798` | `0.90308998699194` |
| `math.log(100, 10)` | `4.6051701859881` | `2` |
| `math.random(0)` | `bad argument #1 to 'random' (interval is empty)` | 返回 `1` |
| `math.randomseed(12345)` 后 `math.random()`（前 6 个） | `0.524180723942,0.088564525379,0.72995266312,0.824061272858,0.719939164286,0.594584144325` | `0.357973746619,0.205390062956,0.791903383171,0.417679665165,0.050962866458,0.316602871542` |
| `math.randomseed(12345)` 后 `math.random(1,1000)`（前 4 个） | `531,19,681,819` | `975,950,131,666` |
| `string.format("%a", 1.5)` | 报错 `invalid option '%a' to 'format'` | `0x...8p+0` |
| `string.format("%A", 1.5)` | 报错 `invalid option '%A' to 'format'` | `0X1.8P+0` |
| `string.format("%p", 1.5)` | 报错 `invalid option '%p' to 'format'` | `NULL` |
| `string.format("%-", 1.5)` | 报错 `invalid option '%' to 'format'` | 报错 `invalid option '%-' to 'format'` |
| `string.format("%9999999999999999999", ...)` | 报错 `invalid format (width or precision too long)` | 报错 `invalid option '%9' to 'format'` |
| `string.format("%s")`（缺少参数） | `bad argument #2 to 'format' (string expected, got no value)`，带源码行号 | `bad argument #2 to 'format' (value expected)`，带源码行号 |
| `debug.getinfo(fn, "nSluf")` | 不含 `nparams` / `isvararg` | 额外包含 `nparams` / `isvararg` |
| `debug.getlocal({})` | `bad argument #1 to 'getlocal' (number expected, got table)` | `bad argument #2 to 'getlocal' (number expected, got no value)` |
| `string.len({})`（直接调用） | `[string "..."]:line: bad argument #1 to 'len' (string expected, got table)` | `bad argument #1 to '?' (string expected, got table)`（无源码位置与函数名） |
| 库表额外函数 | 无 | `coroutine.isyieldable`、`package.searchpath`、`table.move` |
| NaN 输出 | `0/0`、`math.sqrt(-1)`、`(-8)^(1/3)` 的 `string.format("%g", ...)` 为 `-nan` | 为 `nan`（`%a` 也为 `nan`） |

补充：
- 其余本轮测过的 string 错误（`sub` / `rep` / `byte` / `format` 等）已在新提交后与 stock 对齐；`table.setn` 类型/错误、`math.mod`、`string.format("%q")`、`loadstring` 源码错误、`loadstring(dump)` 的 `binary string: Disallowed functionality in precompiled chunk` 均已对齐。
- `tostring(-0)` 在运行时（`local z = 0; local nz = -z`）两边都输出 `-0`；`tostring(0)` 两边都是 `0`。
- 本轮探针的 `num_neg0` / `num_inf` 中出现的 `-0|-0|-0|-0`、`-inf|inf|-nan` 是 **PUC 5.1 编译期常量表伪差异**：同一 chunk 先出现 `-0` 时，PUC 5.1 的常量去重以数值相等判断，把 `0` / `0.0` 也复用成了 `-0.0` 常量槽，进而使后续 `1/0`、`-1/0` 等符号翻转；LuaJIT 不复现该常量去重。它不等同于运行时 VM 的数值差异，但若壳的同一 chunk 含 `-0` 字面量，可能触发同类解析器差异，需单独确认。（本轮已按 PUC 规则补齐零常量共享，见 §8。）

### 4.2 已确认不是主要原因的项

- `string.dump` 头/字节码与 stock 完全一致（含第 1 个壳 canary 的 227 字节整体 hex 一致），`loadstring(dump)` 在两边都以 `Disallowed functionality in precompiled chunk` 失败。
- 仅在 stock 中注入 registry 额外键（`_PRELOAD` 表、`IO2FILE*`、`[2]=3`）不会触发冲突。
- 仅在 stock 中向库表添加 `table.move` / `package.searchpath` / `coroutine.isyieldable`（旧版 VM 对照实验）不会触发冲突。
- 仅在 stock 中让 `debug.getinfo` 多返回 `nparams/isvararg`（旧版 VM 对照实验）不会触发冲突。
- 直接对比全局/库表：LuaJIT 相对 stock 多出 157 个已加载模块与 51 个全局（来自 DontStarveLuaJit2 `AlwaysLoad` 的 UI hook 加载的 DST screens 等）；stock 强制加载 DontStarveLuaJit2 或 `lua_vm_type=game` 时地府仍可加载，因此这些额外模块**大概率**不是冲突根因，但仍需在完全一致的 mod 配置下复核。

## 5. 下一步工作

1. 核实 `require` 错误文本/C 搜索路径：检查 `package.cpath`、`package.loaders`、`package.loadlib` 在 stock 与 LuaJIT 下的差异，并验证壳是否把 `*.so` 搜索路径纳入 `runtime/evidence_conflict` 判定。
2. 按壳可观测性和实现成本逐项修 VM 侧 PUC 一致性：
   - `string.format` 的 `%a/%A/%p` 拒绝、宽度/标志错误文本、缺参数文本；
   - `math.log(x, base)` 忽略 base（或按 PUC 5.1 语义）；
   - `math.random(0)` 的区间检查；PRNG 序列是否需对齐；
   - `debug.getinfo` 去掉 `nparams/isvararg`；
   - 清理 `coroutine.isyieldable`、`package.searchpath`、`table.move`（可在 VM 或 `luajit_surface.lua` 的 PUC 兼容层）；
   - `debug.getlocal` 参数检查；
   - `string.len` 错误位置/函数名；
   - NaN 符号格式（`-nan` vs `nan`）；
   - 视需要处理 PUC 5.1 常量表 `-0` 去重差异。
3. 每修一项后用同一 harness 复跑地府（jit 模式应进入 `modworldgenmain0.lua` / `modmain0.lua`），并补 LuaJIT 侧回归测试 + 地府真实加载验证。

## 6. 本轮证据文件（临时，不在仓库）

- `/tmp/quick_jit.log`、`/tmp/quick_game.log`、`/tmp/stock_withmod.log`
- `/tmp/short_jit.log`、`/tmp/short_stock.log`
- `/tmp/dp_stock.txt`、`/tmp/dp_jit.txt`（完整 differential probe）
- `/tmp/reqmsg_stockmod.log`、`/tmp/reqmsg_jit.log`（require 错误文本）
- `/tmp/glob_stockmod.txt`、`/tmp/glob_jit.txt`（全局/loaded 差异）
- `/tmp/reg2_stock.txt`、`/tmp/reg2_jit.txt`（registry 详细差异）
- `/tmp/short_jit.log` 中 `[gr2]` 段（registry 读取键观测）

## 7. 2026-12-30 更新：调用栈溢出基线修复与地府加载验收

### 7.1 根因

地府壳在 `string.dump` 之后用深递归探针检查 Lua 5.1 的调用帧上限。PUC 5.1 的上限是 `LUAI_MAXCALLS=20000` 个 CallInfo（含 C 帧/错误处理帧）；原 LuaJIT 兼容层只受值栈槽位限制（`LUAI_MAXSTACK=65500`），且没有在栈溢出前按 PUC 的调用帧深度触发，导致壳的 `loadstring("return ...")` 探针失败并生成 `cx:s0101` / `evidence_conflict`。

### 7.2 已落地的 VM 修复

- `LUA_COMPAT_FRAMELIMIT`（x64 + `LUA_COMPAT_TAILCALL_COUNT`）：`vm_x64.dasc` 在 Lua 帧调用/返回路径维护影子深度计数，超限进入 `lj_ds_frame_slow`；`lj_state.c` 按 PUC 调用帧上限触发 `stack overflow`，并在 `lj_err.c` 错误处理中给错误处理器重置帧预算。
- 识别 `FRAME_VARG` 辅助帧并保留 vararg 链的 1 帧余量，使壳目标递归在 PUC 同等调用深度内成功执行 `loadstring`。
- `lj_state_growstack` 在 compat 下不再把当前 Lua 帧替换成 dummy thread frame，保留溢出点的调用者行号；实测非尾递归的 `stack overflow` 行号与 PUC 完全一致，100 万层尾递归仍通过。
- 配套 PUC 表面一致性：`coroutine.isyieldable`、`package.searchpath`、`table.move` 移除；`package.cpath` 默认空；registry `_PRELOAD` 清理；`math.random`/`randomseed` 按 PUC 区间错误检查与 DST stock 实测的 PCG32 序列实现（见 §8）。

### 7.3 验收结果（无 probe mod 的干净 harness）

- standalone 壳：无 `cx:*` 输出，进入 `modimport("modworldgenmain0.lua")`（无引擎模块时按预期报 `module 'map/tasks' not found`）。
- 真实 DST 专用服 `/tmp/test_difu_wait.py jit`（仅 `workshop-3774422345` + 本项目 Mod，无 probe mod）：加载 `modworldgenmain0.lua` → `modmain0.lua` → 全部 `main/*`、`scripts/*`、`yr_fn/*` 模块，无 `cx:*` / `MOD ERROR`，输出 `World generated on build 770015`，`server exit code=0`。
- `ctest -C RelWithDebInfo -R compat51`：24/24 通过（含 `tailcall_depth` / arenagc 变体）。
- `ctest` 相关的 `liblua51Original.so` 已恢复原始构建；所有临时 `[vmclog]`/`[findlog]`/`[capov]`/env 钩子与 `3rd/lua51original` 插桩均已清理。
- 4.1 表残留差异已在本轮全部按 stock 实测修复，见 §8。

## 8. 2026-12-30 更新：4.1 表 PUC 5.1 语义差异收尾

### 8.1 本轮修复

- `math.log`：compat 下忽略第二个及之后的参数，只计算自然对数；`lj_ffrecord.c` 的 traced `recff_math_log` 同步忽略 base。
- `math.random` / `math.randomseed`：DST stock 的 `math.random` 实测不是 libc `rand()` 公式；从 stock 二进制反汇编确认它使用 PCG32 原始 32-bit 输出归一化到 `2^32-1`（`state = ((seed + inc) * mult + inc)`，`inc=0xb47c73972972b7b7`，`mult=0x5851f42d4c957f2d`）。`lib_math.c` 在 `LUA_COMPAT_MATH` 下直接实现该 PCG32 源，`math.random(0)` 等区间/参数错误按 PUC 5.1；兼容构建下把 `math.random`/`math.randomseed` 重建为 0-upvalue C 函数，匹配 `debug.getinfo(...,"u").nups == 0`。注意在 DST 进程里共享库的 `rand()` 会被主可执行文件的同名导出符号抢占，且与 stock Lua 使用的原始 PCG32 输出不同。
- `string.format`：`lj_strfmt_parse51` 按 PUC 5.1 `scanformat` 规则解析：拒绝 `%a`/`%A`/`%p`、重复 flags、超过 2 位的 width/precision、非法 option（包括 `%-`/`%0`/`%1` 等）；缺参数走 `niltv`/`lj_lib_checkstr/num`，错误文本与 stock 一致（`string expected, got no value` / `number expected, got no value`）。`recff_format` 在 traced 路径使用同一解析器并对缺参/错误回退 `recff_nyiu`；`buffer:putf` 保持原 LuaJIT 语义。
- `debug.getinfo`：compat 下拒绝 `'t'` 选项，移除 `nparams`/`isvararg` 字段。`debug.getlocal`：按 PUC 5.1 参数顺序只接受 level/slot，先检查 level，移除 function overload。
- `string.len`：改为 `LJLIB_CF` C 函数，直接调用错误带源码位置与 `'len'` 函数名，数字转字符串行为不变。
- NaN 符号：`lj_strscan.c` 保留 `tonumber("-nan")` 负号，`lj_strfmt_num.c` 按符号位输出 `nan`/`-nan`（`%G` 同理）；`tonumber("nan")` 使用正 canonical NaN。
- PUC 5.1 `-0`/`0` 常量共享：`lj_parse.c` 的 `FuncState.kzero` 记录函数首个零常量的符号，compat 下零常量统一复用该槽并保留 `-0`；同时按 PUC `constfolding` 规则不对除以/模零的常量表达式折叠（避免把 `-1/(1/0)` 折叠后污染同 chunk 的 `0` 字面量，`minmax` 回归测试已覆盖）。
- 新增回归测试 `3rd/luajit/test/compat51/puc51_surface.lua`，并在 `3rd/luajit/CMakeLists.txt` 注册（受 `LUA_COMPAT_STDLIB51_ON` 门控）；覆盖 stock PCG32 序列、库表面、`math.log`、`string.format`、`debug` API、`string.len`、NaN 和 `-0` 常量规则。

### 8.2 验证结果

- 构建：`cmake --build builds/ninja-multi-vcpkg --config RelWithDebInfo --target luajit luajit-arenagc luajit-5.1 luajit-5.1-arenagc -j 8` 成功；最新 `liblua51DS.so`/`liblua51DS_gengc.so` 已复制到 `Mod/deps/`，并同步 staged 到 `builds/ninja-multi-vcpkg/src/DontStarveInjector/RelWithDebInfo/deps/`（CTest 游戏用例加载该 build-tree 副本；此前该副本陈旧导致游戏用例随机误报 `cx:runtime/evidence_conflict`）。
- standalone：`luajit` 与 `luajit -joff` 均通过 `puc51_surface.lua`、`minmax.lua`、`string_format.lua`；`/tmp/puc_diff_all2.lua` 对比 vanilla PUC host 仍有 `source=@`/地址、vanilla 缺失 `%s` 参数的 `(no value)` 文本（DST stock 实测为 `string expected, got no value`，本项目以 stock 为准），以及随机序列差异（vanilla libc `rand()` vs DST stock PCG32；本项目对齐 DST stock）。
- DST stock vs LuaJIT 探针（`/tmp/run_pucprobe.py stock|jit`，同一 probe mod）：规范化后 87/87 行完全一致，包含 PCG32 随机序列（`0.524180723942,...` 与 `531,19,681,819`）、`math.log`、`string.format`、`debug.getinfo/getlocal`、`string.len`、NaN 与 `-0` 常量。
- CTest：`ctest --test-dir builds/ninja-multi-vcpkg -C RelWithDebInfo -R "compat51|luajit_parity|luajit_ds|lua_executor_luajit|lua_executor_puc51" --output-on-failure` 35/35 通过（含新增 `luajit_compat51_puc51_surface(_joff)`、两个 `game_lua_executor_*`）；`game_lua_executor_luajit` 使用最新 staged 库连续 5 次通过。
- 2026-12-31 已 rebase 到 `origin/dontstarve` (`285680d0`) 与 `origin/master` (`69b77d4a`)；重新构建全部 variant 后同一 CTest 集合 35/35 通过，干净地府 harness 仍输出 `World generated`、`server exit code=0`、无 `cx:*`。
- 干净地府 harness（无 probe mod）：`/tmp/test_difu_wait.py jit` 输出 `World generated on build 770015 with save version: 5.27`，`server exit code=0`，无 `cx:*` / `MOD ERROR`；`liblua51Original.so` md5 保持 `3ab37e861c48dff44143561b4f42ec51`，`3rd/lua51original` 无改动。

### 8.3 PR 准备说明

- 改动范围仅为 `3rd/luajit` 的 PUC 5.1 compat 实现与回归测试，以及本调查文档；用户已有脏文件（`.omp/mcp.json`、`3rd/frida-gum-src`、`Mod/modinfo.lua`、签名 JSON 等）不纳入提交。
- 提交前复核：`git -C 3rd/luajit diff --check`、`git diff --check -- docs/difu-puc-parity-findings.md`。
