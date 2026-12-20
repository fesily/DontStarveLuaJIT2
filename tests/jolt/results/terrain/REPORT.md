# 静态网格与岸线接管

macOS arm64 托管 Android 2.3.1 Mac.apk，auto1060 快照，固定出生点 (-16,-16)。
每轮独立进程，按夹具约定结束 (-9)。仅测量窗口接管，不覆盖加载与退出。
这是行为测试，不能从一次诊断运行推算性能收益。

## 场景与结果

原版 Bullet 只读采集到 43 个静态三角网格：组 128 的 31 个共 12246 面，
组 32 的 12 个共 4518 面。组 32 也有竖直墙面，不能简单用地平面替换。
在组 128 的 x=29、z=-16 至 22、y=0 至 2 的实际墙面，从 x=26 和 32
向对侧发射半径 0.5、速度 8 的球，掩码 160；第三个球从 x=26 发射，仅接受组 32。
三个球的 z 依次为 0、3、6，分别采样 24 个 Lua tick。

| 模式 | 左侧球最大 x | 右侧球最小 x | 对照球末次 x | 两侧 Lua 回调 | 两侧 Jolt 接触点 |
|---|---:|---:|---:|---:|---:|
| Bullet | 28.536 | 29.464 | 30.945 | 33 / 33 | 无 |
| Shadow v2 | 28.509 | 29.491 | 31.083 | 34 / 34 | 29 / 29 |
| Jolt 接管 v2 | 28.535 | 29.465 | 31.076 | 30 / 30 | 30 / 30 |

左侧回调法向朝 -X，右侧朝 +X，对照球无侧向回调。Shadow 的 Lua 读数来自 Bullet。
两轮 v2 同时运行移动船、物品撞船沿及 32 → 0 → 1 → 0 约束实验。接管轮
240 子步，全部为单线程预算，派发全世界 10000 条通知；船体末次采样位移
-1.183，最大约束间距 0.003053，船上物品从距船心 3.673 回落到 2.555，
命中新船沿一次。夹具 8 个小物体均存活。原版对照轮没有移动船与船上货物。

## 失败与修正

Shadow v1 在第 6 次外层调用报 `JLIVE_ERROR 6 joint drift`，虽然游戏夹具报告成功，
该轮仍判失败。Bullet 的凹网格船沿与静态网格默认不解算网格对网格碰撞；
薄盒船沿却会与岸线接触。v2 在静态网格掩码排除组 64，保留圆柱船体对岸线的碰撞。
相同偏移保护 0.1 下，第二轮 Shadow 跑完 212 次外层调用、241 子步，最大间距
0.003438。`JHULL` 仍观察到船体与网格接触。该修正针对本存档的组 64 用途，
未验证其他同组对象；第一轮没有逐对记录偏移来源，不据此断言唯一根因。

## 数据路径

`terrain.hpp` 通过 Bullet 只读接口按子网格读取索引、步幅和缩放，复制为本地坐标。
`DJApi.step_mesh` 按创建命令索引接收三角形，单批上限 262144 面。只在首次创建时上传；
两轮 v2 首次均上传 16764 面，之后上传量为零。Jolt 默认单面，因此每面添加反向绕序。
不把 Bullet 对象传给宿主，游戏查询仍走原代理。网格原地修改、旋转及其他过滤配置
不在验证范围内。Shadow v2 第一次宿主输入耗时 10.46 ms，含所有对象创建及建网格，
不是纯网格耗时。后续应在世界建立时完成这项工作。

## 复现

```sh
cmake -S tests/jolt -B builds/jolt-terrain-v1 -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DDJ_ADAPTER_TESTS=ON -DDS_JOLT_SOURCE_DIR="$PWD/builds/jolt-proto-fetch/_deps/joltphysics-src"
cmake --build builds/jolt-terrain-v1 -j 8
ctest --test-dir builds/jolt-terrain-v1 --output-on-failure
run_terrain() {
    local mode=$1
    shift
    python3.12 -B tests/jolt/tools/build_capture.py "builds/terrain-$mode-mod-v3" "$@" || return 1
    set -- --boats --shore
    if [ "$mode" != stock ]; then set -- "$@" --cargo --sail; fi
    ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/capture_drops.py "$@" \
      --stock-module "builds/terrain-$mode-mod-v3/libbullet282_stock.so" \
      --snapshot builds/fixture-v2/auto1060/world.snapshot --fixed-spawn=-16,-16 \
      --menu-timeout 60 --output "builds/terrain-$mode-run-v3" || return 1
    python3.12 -B tests/jolt/tools/check_terrain.py "$mode" "builds/terrain-$mode-run-v3/logs/stock-round0.log"
}
run_terrain stock --audit-terrain
run_terrain shadow --terrain-shadow builds/jolt-terrain-v1/libdj_backend.dylib
run_terrain events --terrain-events builds/jolt-terrain-v1/libdj_backend.dylib
```

原始证据为 `builds/terrain-{audit-run-v1,stock-run-v1,shadow-run-v1,shadow-run-v2,events-run-v2}/`
内的 `android_stress_results.json` 及 `logs/stock-round0.log`。SHA256：

- 快照 `356cce5c7c98d11f15605bd47d0108e353998fd9da84345459a7e6708aebdae2`
- 宿主 `d18fa525ba870c517958aab86e0c08b7394dbcd0be739692852e4d5dbbb37380`
- Bullet 诊断 `4435938e8e5a3e43f731f4373b438affb58515a141c4eda4d57185f1354b9abf`
- Shadow v2 `aedbab8e3d15b69dc82c372f75d0e5a5276c70adf8d0f17b22f2016f84b52b9a`
- 接管 v2 `cb2f88d01009e7da57f3f99e686f8376b87ce4f57014745803a377ec0d9c410e`
