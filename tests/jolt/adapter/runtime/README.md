# macOS 托管 Android ELF 调用 Jolt

结论：本机的 Mac.apk shim 可以让 Android arm64 ELF 用 `dlopen` 打开指定的
macOS arm64 dylib，再用 `dlsym(handle, "dj_get_api")` 取得公共 C ABI。Jolt、
线程池和内存所有权留在 Mach-O 一侧。只验证合成 ELF 和真实 shim，不启动游戏。

## 复现

从仓库根目录运行，先由后端构建提供 `builds/jolt-proto-fetch/libdj_backend.dylib`：

```sh
bash tests/jolt/adapter/runtime/check.sh
# 仅验证缺库、缺符号，无需后端
bash tests/jolt/adapter/runtime/check.sh --missing-only
```

可传入可信 dylib 的绝对路径代替默认路径。`SHIM_DIR` 默认
`$HOME/Mac.apk/runtime/build/bin`，`LLD` 默认 `/opt/homebrew/opt/llvm@16/bin/ld.lld`。
输出在 `builds/jolt-runtime-a`，每次重建并覆盖 `guest.so`，勿并发运行。
完整运行后可检查：

```sh
file builds/jolt-runtime-a/{loader,guest.so} builds/jolt-proto-fetch/libdj_backend.dylib
/opt/homebrew/opt/llvm@16/bin/llvm-readelf -r builds/jolt-runtime-a/guest.so
```

## 加载路径

- `tests/android/build_bullet282_full.py` 使用 Android 21 arm64 Clang 和
  `ld.lld -shared -Bsymbolic`。这里沿用 ELF 目标，改用 freestanding C 和
  `3rd/jolt_adapter/include/backend_api.h`，不链接 Bullet、NDK C++ 运行库或 Jolt 到 ELF。
- `tests/android/enter_game.py`、`stress_ab.py` 通过 `MACAPK_PRELOAD_SO`
  指定 ELF，后者用 `MACAPK_PRELOAD_AFTER=libDontStarve.so`。这里替换触发名为
  `trigger.so`。`loader.c` 直接使用已构建的 `libmacapk-bionic-shim.dylib`
  的 `__macapk_arm64_native_load_abs` 加载触发 ELF，再查找预加载的 `guest.so`
  和 `probe`。不直接加载 guest，构造函数未执行会返回 1。
- 对照 `~/Mac.apk/runtime/translator/src/arm64_native.cpp` 的 preload 批次和
  `bionic_shim.cpp` 的 `__macapk_arm64_dlopen`、`__macapk_arm64_dlsym`：
  `guest.so` 的两个 `JUMP_SLOT` 是 `dlopen` 和 `dlsym`。在构造完成后才打开
  dylib，检查 API 版本、大小及函数指针，逐步读取结果并 release，最后 destroy。
  宿主以 `RTLD_NOLOAD` 和 `dladdr` 核对库来源。库保持驻留。
- 临时 loader 采用 hardened runtime 和宿主相关的四个 entitlement。
  缺 x18 权限时 shim 拒绝加载；不使用 unsafe override。未修改宿主签名。
  实测 guest `getenv("DJ_BACKEND_PATH")` 读不到宿主同名变量，因此把可信
  绝对路径编入 ELF，迁移路径后须重建。不依赖 `DYLD_INSERT_LIBRARIES`。

## 实测与边界

2026-12-18，macOS 26.7.1 arm64。每项独立进程，日志出现
`guest.so: ran 1 init_array entries`。缺库返回 2；打开 shim 但缺入口返回 6。
正例使用初始 y=2 的动态球，重力 -9.81，步长 1/60，第二步无命令：

| DJConfig.threads | guest_rc | 两步 y | 创建前、步进后、销毁后进程线程数 |
|---|---|---|---|
| 1 | 0 | 1.99727499, 1.99182498 | 1, 1, 1 |
| 4 | 0 | 1.99727499, 1.99182498 | 1, 4, 1 |

`../integration/backend_api.cpp` 将 threads 传给 thread_budget；
`3rd/jolt_adapter/src/jolt_backend.cpp` 使用预算减一作为 worker 数。`proc_pidinfo`
采样与新增三个 worker 一致，不证明每个 worker 参与求解或有性能收益。
线程数断言依赖独立进程无其他并发线程变化。

本次 SHA-256：

```text
libmacapk-bionic-shim.dylib f59b9728e9d8cdd8bc42070db3e784e70a17618d3bb575df897be78208a5dced
backend_api.h              1b5ef2f7de340750e902a95ded8b25c56b4a6b4ff2facf59a30d18e8049e8694
libdj_backend.dylib        fb8205eeff783fbbcfcd637ff81e5497ee7d4e0bc50647fe576081c7dc5d17d6
```

实际夹具应在非构造阶段首次绑定并缓存 API，绑定失败时保持原后端。
未覆盖真实宿主启动环境、游戏线程 TLS、实际步入口、接触数组、多世界、
长时间运行或影子差分。shim 私有接口和签名要求可能变化。本路线不适用于
Android 真机，亦不构成游戏内接入或性能验收。
