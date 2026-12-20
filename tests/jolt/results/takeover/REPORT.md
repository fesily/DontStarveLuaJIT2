# 1504 / 1060 动态体接管诊断

2026-12-18，macOS arm64 托管 Android 2.3.1 Mac.apk。每场景一次只读审计、一次接管，串行运行。仅在指定快照、预热后的测量窗口内，由宿主 Jolt 四线程预算同步解算所有动态体。不是 Android 真机、服务器或通用兼容性测试。证据见 [summary.json](summary.json)。

| 接管窗口 | 1504 战斗 | 1060 冷热 |
|---|---:|---:|
| 预热 / 测量 ticks | 180 / 300 | 60 / 150 |
| 外层调用 / Jolt 子步 | 392 / 600 | 251 / 300 |
| Jolt 刚体数（含静态） | 1516–1520 | 1190–1430 |
| 仅留在 Bullet 的静态网格 | 48 | 43–44 |
| 动态体写回次数 | 699174 | 281928 |
| 删除命令 / 速度命令 | 373 / 158161 | 667 / 24721 |
| 校验的接触记录 | 1576720 | 120637 |
| 最大速度 | 70.81 | 21.53 |
| 结束存活实体 | 1504 / 1504 | 1060 / 1060 |

两轮完成，未触发非有限值、速度 ≥200、任一坐标绝对值 ≥1024 或原点低于 -2 的保护。1504 仅第 154、177、178 子步速度峰值超过 30，第 154 步达 70.81，末步为 21.51。没有持续发散；未记录峰值对象，原因未定。两轮均由夹具在完成后终止（-9），不证明正常析构退出。写回次数是执行计数，不等于逐实体 Lua 读回。

## 准入与边界

只读 Bullet 轮的 1504 / 1060 分别记录 600 / 301 步，无约束、网格接触点、非零力矩、CCD 阈值或偏离世界重力的非零合力。此检查不识别相互抵消的力。独立运行的实际子步数可以不同。

另跑 8 件物体场景 240 步：同一预测入口限定调用 `getNumConstraints()` 与读取 `+0x124` 每步一致。编号 0–41 均为 32 条启用约束，首条类型 11（固定），第 42 步起为零。期间全世界每步 4 个网格接触点，共 168 个，未归因到受控物体。故不能把压力窗口的网格排除策略扩展到加载期或任意场景。

`--replace-live` 在生成的包装代码里替换测量阶段工作：预测入口扫描增量，碰撞入口首次清理旧算法，岛入口检查约束与外力，求解入口调用 Jolt，积分入口整批校验后写动态体、更新 AABB 和宽相对，再保存基准。原外层累计器、重力与清力、tick、预测接触、actions、激活更新和 MotionState 同步保留。Jolt 自行施加重力，不转发 Bullet 重力。失败终止夹具，不补跑。

静态网格保留查询代理但不参加 Jolt 碰撞；未验证即时查询。接触只校验双方句柄、点、法向，不派发 Lua。沿用 Shadow 对形状、材质、质量不变的假设，不同步独立唤醒。非正式 A/B：`stock` 只是构建标签，五阶段计时含义已改变，不能当作原 Bullet 样本。下一轮优先跑订阅回调正控，再做无诊断日志的配对计时。

## 复现

仓库根目录执行，每次使用新目录。后端 SHA256 `6c96f6f345dcd8eba695d7a59286f97cc640f6bbdda6a2451f44cc46306d8653`。

```sh
export ORCA_BACKGROUND_LAUNCH=1
python3.12 -B tests/jolt/tools/build_capture.py builds/jolt-take-v1 --replace-live builds/jolt-proto-fetch/libdj_backend.dylib
python3.12 -B tests/android/stress_ab.py --arms stock --stock-module builds/jolt-take-v1/libbullet282_stock.so --scene 1060 --snapshot builds/fixture-v2/auto1060/world.snapshot --fixed-spawn=-16,-16 --warmup-ticks 60 --ticks 150 --menu-timeout 60 --output builds/take1060-v1
python3.12 -B tests/android/stress_ab.py --arms stock --stock-module builds/jolt-take-v1/libbullet282_stock.so --scene 1504 --snapshot builds/fixture-v2/world --fixed-spawn 0,0 --warmup-ticks 180 --ticks 300 --menu-timeout 60 --output builds/take1504-v1
python3.12 -B tests/jolt/tools/check_takeover.py builds/take1504-v1 builds/take1060-v1
```

只读轮用 `build_capture.py builds/jolt-audit-v1 --audit` 替换模块，复用上述压力命令并改输出目录。小物体用 `build_capture.py builds/jolt-audit-drops-v1 --audit-drops` 构建，再按[局部接管](../replace/REPORT.md)的 `capture_drops.py --observe` 命令换模块及目录。检查器可在两个接管目录后追加 `builds/audit1504-v1 builds/audit1060-v1 builds/audit-drops-v1 新摘要路径`。
