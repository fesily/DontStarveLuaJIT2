# 船只固定约束：休眠与单船唤醒

macOS 托管 Android 2.3.1 Mac.apk，原版 Bullet 解算，单次诊断。
使用 auto1060 存档和 8 个小物体夹具，不是 1060 压力计时，也未启用 Jolt 接管。
120 tick 共 240 子步，8 个小物体全部存活，夹具结束主动终止进程（-9）。

## 同一进程的证据

| 子步（从测量窗口开始） | 世界对象 | 启用约束 | Lua 观察 |
|---|---:|---:|---|
| 0–35 | 245 | 32 | 初始 28 `boat_otterden`、3 `boat_pirate`、1 `boat`，均有辅助体 |
| 36–109 | 181 | 0 | tick 63 全部收到 `OnPhysicsSleep`，原函数返回后辅助体字段为空 |
| 110–111 | 183 | 0 | tick 100 对普通船调用 `StartBoatPhysics`，收到 `OnPhysicsWake`，辅助体 GUID 改变 |
| 112–169 | 183 | 1 | 仅普通船所在的 XZ (80, -376) 有约束 |
| 170–239 | 181 | 0 | tick 130 调用 `StopBoatPhysics`，再次收到休眠回调 |

Lua tick 是游戏绝对计数，不能直接当子步编号。`JAUDIT`、`JJOINT` 在预测前采集，
`JMODEL_CONTACT` 给出世界对象总数。每步约束数、启用数与逐条记录数一致。
1210 条记录（32 × 36 + 58）均为类型 11 `FIXED_CONSTRAINT_TYPE`：
端 A 是组 64 的三角网格（21），端 B 是组 512 的圆柱（13）。每步端点 UID 不重复，
两端 XZ 在打印精度内相同。第 0 步按 XZ 最近邻匹配全部 32 艘 Lua 船，最大距离
0.002763。没有 `invalid boat collision, removing.` 日志。

## 接入要求

对照 `~/Downloads/scripts.zip` 内 `scripts/prefabs/boat.lua:235–252,300–342,685–717`：
创建辅助体后 `DoTaskInTime(0)` 才对齐位置并 `ConstrainTo`；休眠时先
`ConstrainTo(nil)` 再 `Remove()`。原生采样能看到分步绑定和成对消失，
不能分辨同一子步之间的删除顺序。`scripts/components/boatdrifter.lua:37–40,79–87`
解释了静止船进入实体休眠后为何会延迟退出物理。

Jolt 应按每步实际连接关系增删约束，不按 prefab、距离或固定延迟推断。
保留两个独立身份与过滤组；先解绑再销毁，先创建再绑定。不能把唤醒前的辅助体
句柄沿用到唤醒后。当前 `replace_live.hpp` 仍拒绝显式约束。

下一项行为测试：移动船体时船沿跟随，小物体能在船内活动、撞到边界，不被实心圆柱推出。
本地 Jolt `MeshShape.h:82–83` 要求动态网格自行提供质量且不能与网格或高度场碰撞；
可先试用 20 段薄盒围成空心船沿。另需核对真实接触派发：
`scripts/components/boatphysics.lua:7–24` 对世界、阻挡物或其他船的纯竖直法向会触发销毁。
本轮未验证移动、船沿碰撞或 Jolt 回调。

## 复现

```sh
python3.12 -B tests/jolt/tools/build_capture.py builds/jolt-boat-audit-v2 --audit-drops
ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/capture_drops.py --boats \
  --stock-module builds/jolt-boat-audit-v2/libbullet282_stock.so \
  --snapshot builds/fixture-v2/auto1060/world.snapshot --fixed-spawn=-16,-16 \
  --menu-timeout 60 --output builds/boat-audit-v2
python3.12 -B tests/jolt/tools/check_boats.py builds/boat-audit-v2/logs/stock-round0.log
```

本轮日志：`builds/boat-audit-v1/logs/stock-round0.log`。检查器针对这份存档和静止船，
要求观察到 32 → 0 → 1 → 0，不固定切换子步。若测量开始时船已经休眠，不能用该轮验证初始约束。

- 快照 SHA256 `356cce5c7c98d11f15605bd47d0108e353998fd9da84345459a7e6708aebdae2`
- 已预载诊断模块 SHA256 `694f5133a566d1a13980c937edcc54be182e50cf8f1c2c436001ba065918e02f`
- 对照脚本归档 SHA256 `6cf769e8cf14a7b29edfcaae896ca45f797b38d8c300e61462bc489604126fc7`

## Jolt 独立模型

第二阶段使用原生 Jolt v5.3.0 Release，没有运行游戏。`src/boats.cpp` 在同一个
`JoltBackend` 内循环复用槽位并递增代次。每组 80 次，覆盖半径 4、3.75 各 20 个面中心
和 20 个接缝。步长 1/60，重力 -40。船体为质量 500 的圆柱，船沿为质量 1000 的
20 段薄盒，内壁按半径加 0.2 的正二十边形布置，厚度 0.08 向外。两端均锁旋转。

先独立走两步，再固定当前相对姿态。每轮验证重复绑定、带约束销毁、过期代次解绑
都被拒绝。仅给船体施加一次反向速度 3，向外发射两个半径 0.5、质量 1 的球：
普通物品（256/8928）必须产生侧向船沿接触，投射物对照（256/32）必须越过船沿。
观察 90 步后先解绑再销毁。这里模拟的是物理世界成员增删，不是引擎的休眠判定。

| 发射速度 | 物品 CCD | 每个线程预算下挡住次数 | 最大穿入量 | 两刚体原点最大距离 |
|---:|---|---:|---:|---:|
| 10 | 关 | 80/80 | 0.123728 | 0.00003254 |
| 10 | 开 | 80/80 | 0.123728 | 0.00003254 |
| 30 | 关 | 80/80 | 0.440299 | 0.00012046 |
| 30 | 开 | 80/80 | 0.056688 | 0.00000526 |

线程预算 1 和 4 各跑一次，表中输出精度下结果相同。合计 640 次重建、60808 子步，
对照球全部通过。预算不是实际线程利用率。5 项 CTest 通过。

初版按球面越过外接圆 0.08 判失败，速度 10、半径 3.75 的首个接缝实测 0.119037，
发生接触且最终球心距船心 2.9176。改为计算球面越过各面内壁的最大距离，
并将“挡住”与“浅穿入”分开：球心不能穿过内壁，结束时整个球须回到内切圆内；
离散穿入小于一步相对位移预算 `(speed + 1)/60`，扫掠工况仍要求小于 0.08。
Jolt 默认 `mLinearCastThreshold` 为内半径的 0.75 倍，本例阈值 0.375，
速度 10 的初始单步位移约 0.167，速度 30 则为 0.5。高速离散组虽未穿出，
穿入已接近球半径，不建议用它推断更小物品也安全。尚未改变游戏侧 CCD 策略。

```sh
cmake -S tests/jolt -B builds/jolt-boats-v1 -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DDJ_ADAPTER_TESTS=ON -DDS_JOLT_SOURCE_DIR="$PWD/builds/jolt-proto-fetch/_deps/joltphysics-src"
cmake --build builds/jolt-boats-v1 -j 8
builds/jolt-boats-v1/jolt_same_frame_probe --boats
ctest --test-dir builds/jolt-boats-v1 --output-on-failure
```

## 真实游戏接管

第三阶段在同一 auto1060 快照的三个独立 Mac.apk 进程中串行执行。仅测量窗口内
替换，非加载期、真机或专服。普通船唤醒 5 个 tick 后，从船心以速度 10 沿 +X
发射一个 `MakeInventoryPhysics` 物品（质量 1，半径 0.5）。记录 21 次 Lua 相对位置。
移动轮另调用 `boatphysics:DoApplyForce(-1, 0, 2)`。每种场景只跑一次，不比较性能。

| 模式 | 实际子步 | 最大两端间距 | Lua 物品距船心峰值 / 末值 | 船沿 Lua 命中 |
|---|---:|---:|---:|---:|
| Shadow，Bullet 驱动 | 240 | 0.003072 | 3.616 / 3.141 | 1 |
| Jolt 接管，静船 | 241 | 0.003077 | 3.633 / 3.220 | 1 |
| Jolt 接管，移动船 | 240 | 0.003071 | 3.611 / 2.515 | 1 |

三轮均观测到 32 对绑定、全部解绑并移出、单船两体先加入再绑定、再次解绑移出。
Lua 命中的 GUID 均为唤醒后新建的辅助体，法向 `(-1,0,0)`。移动轮末次采样船体
X 位移 -1.20539。没有触发非法碰撞销毁。8 个夹具小物体均存活，进程按夹具约定
结束（-9），未验证正常退出。接管两轮分别派发全世界 8004、9771 条原生通知，
均为自适应调度的单线程路径。Shadow 的 205 次外层调用与子步数不能直接比较。
静船接管首次按固定 240 步校验失败；实际五阶段均为 241 次，改为与各阶段计数交叉验证。

`DJ_BOATS` 限定在两个专用构建入口。按形状、尺寸、质量与过滤组识别船体和船沿，
由网格局部包围盒推断已知半径，不解析任意三角网格。按实际启用的固定约束连接
两端，不按空间邻近猜测；仅支持不共享端点的动态对，以绑定时相对位姿为准。
同批先解除所有过期连接，再绑定并移除消失对象。未知输入在 Shadow 停影子，
接管模式终止测试进程。静态地形网格仍仅作为 Bullet 查询代理，未覆盖船撞岸、
船撞船、运行时质量或形状变化、回调删除对象及长时间槽位复用。

### 复现与证据

先按上一节构建宿主。使用新目录，逐局运行，`stock` 是构建标签。

```sh
python3.12 -B tests/jolt/tools/build_capture.py builds/boat-shadow-mod-v3 --boats-shadow builds/jolt-boats-v1/libdj_backend.dylib
python3.12 -B tests/jolt/tools/build_capture.py builds/boat-events-mod-v3 --boats-events builds/jolt-boats-v1/libdj_backend.dylib
run_boat() {
    ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/capture_drops.py --boats --cargo ${3:-} \
        --stock-module "builds/boat-$1-mod-v3/libbullet282_stock.so" \
        --snapshot builds/fixture-v2/auto1060/world.snapshot --fixed-spawn=-16,-16 \
        --menu-timeout 60 --output "builds/boat-$2-run-v3" || return 1
    python3.12 -B tests/jolt/tools/check_boat_live.py "$1" "builds/boat-$2-run-v3/logs/stock-round0.log" ${3:-}
}
run_boat shadow shadow
run_boat events events
run_boat events sail --sail
```

本地证据：`builds/boat-{shadow,events,sail}-run-v2/` 的 `android_stress_results.json`
及 `logs/stock-round0.log`。首版 Android 构建缺少 `initializer_list`，改用定长数组后构建 v2。

- 宿主 SHA256 `3220b5d2e2f53223d0dee546d2a80e3d259d8cb0e45917237521666200d24492`
- Shadow SHA256 `a3e72fa8267b257b509b3adc9760c65f645acc55b53f2004f55290e1bf770bd5`
- 接管 SHA256 `640170b6fe4f36c522c07db15afb8627a188aae6741eb81f0429b435d70b4b03`
