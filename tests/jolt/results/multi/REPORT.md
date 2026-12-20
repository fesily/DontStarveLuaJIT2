# 独立世界与真实析构

客户端、地面服、地穴服各自拥有物理状态，跨世界交互由游戏原有的本地 RPC 负责。
适配器不解释 RPC，不共享实体映射，不根据线程、地形或动态体数量判断游戏角色。
这里的编号仅指本进程的构造顺序，不等于角色编号。

## 实现

构建器只在输出目录生成 `btDiscreteDynamicsWorld.cpp` 副本，在构造和析构中
注册、释放上下文。注册表最多 8 个同时存活的世界。每个实例有独立的宿主、
槽位代次、约束、网格、输入基线、调度和步末通知队列。同一线程可以依次推进
不同世界，同一世界不允许重入或更换步进线程。宿主调用线程的临时缓存
仅在 step 内绑定。首次使用才创建 Jolt 实例，只有地面的世界也参与。

`JCTX` 前缀标记实例。`JNEW` 和 `JDESTROY` 对应真实构造、销毁。
`JWORLD_WINDOW` 和 `JWINDOW_END` 只是原测量夹具的统计边界，仍只选取
测量线程上的一个有动态体的世界。窗口内的 `JLIVE_DONE` 为累计快照，
不表示析构。`--world-*` 保留为上一轮对照。

## 实测

macOS arm64 托管 Android 2.3.1 Mac.apk，auto1060 快照，独立进程各一轮。
两轮均有 3 次构造、1 次析构，最多 2 个实例同时存活。实例 2 在实例 3
构造前销毁，二者使用同一线程。实例 1 在另一线程继续推进。

| 模式 | 实例 1 | 实例 2（已析构） | 实例 3（测量对象） |
|---|---:|---:|---:|
| Shadow，外层调用 | 1023 | 319 | 365 |
| 接管，固定子步 | 1224 | 371 | 476 |

接管轮实例 3 在测量前执行 210 子步，测量中执行 240 子步，测量结束后
又记录到 26 子步。到测量结束，累计派发 104135 条原生通知，其中 83898 条
发生在窗口前。累计创建 9272、销毁 9092、复用 8801 次，槽位高水位 471。
43 个地形网格只上传一次。船体最大约束间距 0.006055，货物命中新船沿，
岸线两侧球分别收到 29 次侧向 Lua 通知，对照球通过，8 个小物体存活。

原生 `jolt_adapter` 回归另起三个宿主世界，使用相同句柄和不同位置并行推进，
销毁重建一个后验证另外两个仍保留原有运动状态。该测试不是三端联网实验。
游戏夹具仍以 -9 结束，未验证剩余两个世界的正常退出、带完整地形的世界
卸载或三个同时有动态负载的客户端和服务器。没有从地址推断游戏角色。
每个实例目前独占定长缓冲区和自己的线程池，未测内存及多世界性能。

## 复现

```sh
cmake -S tests/jolt -B builds/jolt-multi-v1 -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DDJ_ADAPTER_TESTS=ON -DDS_JOLT_SOURCE_DIR="$PWD/builds/jolt-proto-fetch/_deps/joltphysics-src"
cmake --build builds/jolt-multi-v1 -j 8
ctest --test-dir builds/jolt-multi-v1 --output-on-failure
```

分别取 `mode=shadow` 和 `mode=events`，串行执行：

```sh
mode=shadow
python3.12 -B tests/jolt/tools/build_capture.py "builds/multi-$mode-mod-v2" \
  "--multi-$mode" builds/jolt-multi-v1/libdj_backend.dylib
ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/capture_drops.py \
  --churn --boats --cargo --sail --shore \
  --stock-module "builds/multi-$mode-mod-v2/libbullet282_stock.so" \
  --snapshot builds/fixture-v2/auto1060/world.snapshot --fixed-spawn=-16,-16 \
  --menu-timeout 60 --output "builds/multi-$mode-run-v2"
python3.12 -B tests/jolt/tools/check_terrain.py "$mode" \
  "builds/multi-$mode-run-v2/logs/stock-round0.log" --multi --world-churn
```

原始日志及结果：`builds/multi-{shadow,events}-run-v1/{logs/stock-round0.log,android_stress_results.json}`。
SHA256：

- 宿主 `e23a1a53bb968cc2ec61dd004fcea14bd9209674c7a11589cfc1817358cb2c28`
- Shadow `e9c7db743406d69fa4ec1a2e90f384300fc9dc1b10d8b5a899e10bc3c8160744`
- 接管 `0804743d78ef51846fae53fed2a18bbed18c95a618d38f49afee6772eb798320`
