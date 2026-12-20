# Jolt 异常速度记录与离线重放

仅用于本机诊断。`DJ_FLIGHT` 在构建目录生成两个 Jolt 源文件的插桩副本。
普通构建没有探针，不需要 zlib。诊断构建改变调度和耗时，不能用来比较性能。

```sh
cmake -S tests/jolt -B builds/jolt-flight-v1 -G Ninja -DCMAKE_BUILD_TYPE=Release -DDJ_ADAPTER_TESTS=ON -DDJ_FLIGHT=ON -DDS_JOLT_SOURCE_DIR="$PWD/builds/jolt-proto-fetch/_deps/joltphysics-src"
cmake --build builds/jolt-flight-v1 -j 8
ctest --test-dir builds/jolt-flight-v1 --output-on-failure
host=builds/jolt-flight-v1/libdj_backend.dylib
python3.12 -B tests/jolt/tools/build_capture.py builds/jolt-flight-mod-v1 --multi "$host"
ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py builds/flight-run-1 --module builds/jolt-flight-mod-v1/libbullet282_stock.so --flight-host "$host" --measurement-only --protect-player --timeout 1800
```

每个宿主世界独立写 `flight-N.gz`，N 是宿主创建序号，不代表世界角色。
从创建起按调用记录配置、命令、网格顶点、订阅表和输出运动状态 CRC32。
磁盘使用随运行时长增加；只对有界长测启用。`--multi` 每次调用一个子步。
当输出速度达到 200 时，先关闭该世界的压缩流，再导出最后 8 次调用的 `flight-N.log`。
不改原有 trap。以 `game.log` 的 `JFLIGHT_SPEED` 定位文件，检查 `JFLIGHT_ERROR`。
其他世界可能被强制终止，未触发的流不视为完整异常记录。

- `M epoch slot:gen positionXYZ velocityXYZ`：提交前的宿主输出。
- `V epoch slot:gen 0:0 velocityXYZ ...`：速度约束求解后、积分裁限前，速度至少 200；末尾补零。
- `C epoch A B normalXYZ pointAXYZ depth normalLambda frictionLambda1 frictionLambda2`：
  `StoreAppliedImpulses` 回写的接触点，方向 A 到 B，深度为正表示穿透，负表示分离。
  三个冲量是该点最终累计值，不是逐迭代变化；不含固定关节。按工作线程合并，行序不代表时间。

对实际触发的文件运行 `builds/jolt-flight-v1/dj_replay <flight-N.gz>`，仅使用可信的同构建记录。
按原预算策略从头重放，不依赖游戏；逐步比对运动 CRC 和首个越界句柄，首次偏离即报错。
校验不涵盖隐藏缓存或每个接触点。外部设置全新绝对路径 `DJ_FLIGHT_PREFIX` 可再次输出重放日志。
`dj_replay --fixture` 用显式速度命令验证触发及回放，不代表复现真实异常。
