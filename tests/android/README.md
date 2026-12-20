# DST Android 2.3.1 测试工具

**[Bullet 独立 A/B 夹具](bullet/README.md)** 包含构建器、运行器、原生模块、诊断补丁、离线测试和历史实验记录。不需要构建主项目、Jolt 或 LuaJIT。

从仓库根目录运行：

```sh
python3 -B tests/android/bullet/test_fixture.py
python3 -B tests/android/bullet/build.py --help
python3 -B tests/android/bullet/run.py --help
```

本目录保留共享的 Mac.apk 启动和世界准备工具：

| 文件 | 用途 |
|---|---|
| `enter_game.py`、`fixture_console.cc` | 构建控制台预加载模块，启动游戏，发送脚本 |
| `fixture.lua` | 创建托管世界，进入游戏并关闭弹窗 |
| `world_snapshot.lua`、`scene_origin.lua` | 捕获与回放世界，确定压力场景出生区 |

旧命令 `tests/android/build_bullet282_full.py`、`tests/android/stress_ab.py` 和 `tests/android/test_stress_ab.py` 仍可用。前两个入口也保留供现有工具导入的 Python 模块接口。Jolt 的构建、运行和测试见 [tests/jolt](../jolt/README.md)。
