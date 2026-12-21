#!/usr/bin/env python3
"""Launch DST Android 2.3.1 under Mac.apk and enter gameplay via the engine console.

The fixture is an SDK module plugin (fixture_console.cc + generated NativeModule.hpp).
The preloaded Android SDK framework admits and starts the guest module, which
installs the console hooks and leaves only the Client0 instance reading std::cin.
All gameplay automation lives in fixture.lua, staged into the game's
<saves>/motd_images/ KleiFile mount and loaded through the engine stdin console
with `dofile("dst_android_fixture.lua")`. The script hosts from MainScreen,
then is reloaded after the engine restarts instance_0, calls LobbyScreen's
spawn callback directly (Wilson default, no button/panel clicks), closes the
post-spawn dialog, and reports the HUD screen once ThePlayer exists.

macOS-only; requires a built Mac.apk runtime with guest preload support, a warm
DST 2.3.1 android-root cache, and the built Android loader and fixture.
"""
import argparse
import glob
import os
import re
import shutil
import subprocess
import sys
import time

DEFAULT_APK = "~/Downloads/dont-starve-together-mod_2.3.1-an1.com1.apk"
DEFAULT_ROOT = "~/Library/Application Support/MacApk/com.playdigious.dst/android"
DEFAULT_RUNTIME = "~/mac.apk/runtime/build/bin/macapk-runtime"
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
DEFAULT_LOADER = os.path.join(REPO, "builds", "sdk-android-guest", "libdst_sdk_android_loader.so")
DEFAULT_PLUGIN = os.path.join(REPO, "builds", "sdk-android", "android-fixture", "libfixture_console.so")
DEFAULT_CONTRACTS = os.path.join(REPO, "builds", "sdk-android", "android-contracts")
SDK_LOADER_DIR = os.path.join(REPO, "sdk-android", "loader")
SDK_HOOK_DIR = os.path.join(REPO, "sdk-android", "hook")
FIXTURE_PLUGIN_SRC = os.path.join(HERE, "fixture_console.cc")
FIXTURE_LUA_SRC = os.path.join(HERE, "fixture.lua")
FIXTURE_LUA_NAME = "dst_android_fixture.lua"
FIXTURE_LOAD_CMD = 'dofile("%s")' % FIXTURE_LUA_NAME
FIXTURE_MOUNT_SUBPATH = os.path.join(
    "sdcard", "Android", "data", "com.playdigious.dst", "files", "saves", "motd_images",
)


def sdk_runtime_env(loader, modules):
    # Mac.apk's Android environment hides the loader's module list. Host mode
    # exposes the entire child environment to the guest, so never copy environ.
    paths = [os.fspath(path) for path in modules]
    if not paths or any(not path or ":" in path for path in paths):
        raise ValueError("expected nonempty SDK module paths without ':'")
    env = {key: os.environ[key] for key in ("HOME", "USER", "PATH", "LANG", "ORCA_BACKGROUND_LAUNCH")
           if key in os.environ}
    env.update(MACAPK_ANDROID_ENVIRON="0", MACAPK_PRELOAD_SO=os.fspath(loader),
               MACAPK_PRELOAD_AFTER="libDontStarve.so", MACAPK_MOUSE_POINTER="0",
               MACAPK_PAUSE_WHEN_HIDDEN="0", DST_SDK_ANDROID_MODULES=":".join(paths))
    return env


def find_lld():
    candidates = [
        shutil.which("ld.lld"),
        "/opt/homebrew/opt/llvm@16/bin/ld.lld",
        "/opt/homebrew/opt/llvm@17/bin/ld.lld",
        "/opt/homebrew/opt/llvm/bin/ld.lld",
    ]
    candidates += sorted(glob.glob("/opt/homebrew/Cellar/llvm@*/bin/ld.lld"))
    for path in candidates:
        if path and os.path.isfile(path):
            return path
    raise SystemExit("ld.lld not found (need an LLVM linker for the arm64 plugin ELF)")


def build_sdk_plugin(source, out_dir, output_name, defines=(), contracts=DEFAULT_CONTRACTS):
    if not os.path.isfile(os.path.join(contracts, "NativeModule.hpp")):
        raise SystemExit(
            f"Missing generated Android contracts: {contracts} (build sdk-android first)")
    os.makedirs(out_dir, exist_ok=True)
    stem = os.path.splitext(os.path.basename(source))[0]
    obj = os.path.join(out_dir, stem + ".o")
    hook_obj = os.path.join(out_dir, "AndroidHook.o")
    so = os.path.join(out_dir, output_name)
    clangxx = shutil.which("clang++") or "/usr/bin/clang++"
    resource = subprocess.check_output(
        [clangxx, "-print-resource-dir"], text=True).strip()
    command = [
        clangxx, "--target=aarch64-linux-android21", "-std=c++20", "-fPIC", "-O2",
        "-ffreestanding", "-nostdinc", "-isystem", os.path.join(resource, "include"),
        "-fno-exceptions", "-fno-rtti", "-w",
        "-I", contracts, "-I", SDK_HOOK_DIR,
        *defines,
        "-c", source, "-o", obj,
    ]
    subprocess.run(command, check=True)
    hook_command = [
        clangxx, "--target=aarch64-linux-android21", "-std=c++20", "-fPIC", "-O2",
        "-ffreestanding", "-nostdinc", "-isystem", os.path.join(resource, "include"),
        "-fno-exceptions", "-fno-rtti", "-w",
        "-I", SDK_HOOK_DIR,
        "-c", os.path.join(SDK_HOOK_DIR, "AndroidHook.cpp"), "-o", hook_obj,
    ]
    subprocess.run(hook_command, check=True)
    subprocess.run([find_lld(), "-shared", "-z", "norelro", "-o", so, obj, hook_obj],
                   check=True)
    return so


def build_fixture_plugin(out_dir, world_seed=None, contracts=DEFAULT_CONTRACTS, *, adaptive_gc=False):
    defines = [f"-DFIXTURE_WORLD_SEED={int(world_seed)}"] if world_seed is not None else []
    if adaptive_gc:
        # Freestanding fixture has no compiler-rt __aarch64_cas8_* helpers.
        defines.extend(["-DFIXTURE_ADAPTIVE_GC=1", "-mno-outline-atomics"])
    return build_sdk_plugin(
        FIXTURE_PLUGIN_SRC, out_dir, "libfixture_console.so", defines, contracts)


def fixture_mount(android_root):
    # The engine's MOTDImageLoader mounts a LocalFileSystem at
    # <PersistUserStorage>/motd_images/, and console dofile() resolves relative
    # files through that mount; this is the Android 2.3.1 writable local mount.
    mount = os.path.join(android_root, FIXTURE_MOUNT_SUBPATH)
    os.makedirs(mount, exist_ok=True)
    return mount


def stage_lua(android_root, name, content):
    staged = os.path.join(fixture_mount(android_root), name)
    with open(staged, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)
    return staged


def stage_fixture_lua(android_root):
    with open(FIXTURE_LUA_SRC, "r", encoding="utf-8") as fh:
        return stage_lua(android_root, FIXTURE_LUA_NAME, fh.read())


def read_log(path):
    try:
        with open(path, "rb") as fh:
            return fh.read().decode("utf-8", "replace")
    except OSError:
        return ""


def wait_for(log_path, pattern, timeout):
    rx = re.compile(pattern)
    deadline = time.time() + timeout
    while time.time() < deadline:
        text = read_log(log_path)
        if rx.search(text):
            return text
        time.sleep(0.25)
    return None


def send_console_line(proc, line):
    proc.stdin.write((line + "\n").encode())
    proc.stdin.flush()


def drive_to_gameplay(proc, log_path, menu_timeout, game_timeout):
    """Host from MainScreen, reload after instance restart, enter gameplay."""
    if not wait_for(log_path, r"\[dst-sdk-android\] startup ok", 15):
        raise RuntimeError("SDK guest startup failed:\n" + read_log(log_path)[-3000:])
    if not wait_for(log_path, r"\[android-fixture\] console vtable hook installed", 15):
        raise RuntimeError("SDK plugin initialization did not install the vtable hook")
    if not wait_for(log_path, r"\[android-fixture\] console PLT hook installed", 15):
        raise RuntimeError("PLT hook failed to install")
    text = wait_for(log_path, r"\[instance_0\].*\[FrontEnd\] End Fade", menu_timeout)
    if text is None:
        raise RuntimeError("timed out waiting for the frontend")
    if "THREAD - started 'StreamInput'" not in text:
        raise RuntimeError("console input thread is disabled (console_enabled?)")
    # "[MOTD] Done Loading." follows MainScreen and means MOTDImageLoader has
    # mounted <saves>/motd_images/, so console dofile() can find our script.
    text = wait_for(log_path, r"\[MOTD\] Done Loading\.", menu_timeout)
    if text is None:
        raise RuntimeError("timed out waiting for MainScreen/MOTD mount")

    send_console_line(proc, FIXTURE_LOAD_CMD)
    if not wait_for(log_path, r"\[DST_ANDROID_FIXTURE\]\s+HOSTING", 15):
        raise RuntimeError("fixture.lua did not host from MainScreen; log tail:\n" +
                           "\n".join(read_log(log_path).splitlines()[-12:]))

    # OnHostButton restarts instance_0's Lua state. Reload fixture.lua via
    # the console once the restart is logged; repeat until the new Lua
    # state accepts it (the script guards against duplicate loads).
    end = time.time() + game_timeout
    reload_started = False
    result = None
    while time.time() < end:
        text = read_log(log_path)
        if re.search(r"\[DST_ANDROID_FIXTURE\]\s+HOST_RESULT\tfalse", text):
            raise RuntimeError("OnHostButton failed; log tail:\n" +
                               "\n".join(text.splitlines()[-12:]))
        entered = re.search(
            r"\[DST_ANDROID_FIXTURE\]\s+ENTERED\t([^\t\n]*)", text)
        if entered:
            result = entered.group(1)
            break
        if not reload_started and "restart called on (lua) instance_0" in text:
            reload_started = True
        if reload_started:
            after_restart = text.split(
                "restart called on (lua) instance_0", 1)[1]
            if not re.search(
                    r"\[DST_ANDROID_FIXTURE\]\s+LOADED", after_restart):
                send_console_line(proc, FIXTURE_LOAD_CMD)
        time.sleep(0.6)
    if result is None:
        raise RuntimeError("timed out waiting for fixture ENTERED; log tail:\n" +
                           "\n".join(read_log(log_path).splitlines()[-16:]))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk", default=os.path.expanduser(DEFAULT_APK))
    parser.add_argument("--android-root", default=os.path.expanduser(DEFAULT_ROOT))
    parser.add_argument("--runtime", default=os.path.expanduser(DEFAULT_RUNTIME))
    parser.add_argument("--log", default="/tmp/dst231_enter_game.log")
    parser.add_argument("--menu-timeout", type=float, default=45.0)
    parser.add_argument("--game-timeout", type=float, default=90.0)
    parser.add_argument("--sdk-loader", default=DEFAULT_LOADER, type=os.path.abspath)
    parser.add_argument("--sdk-plugin", default=DEFAULT_PLUGIN, type=os.path.abspath)
    parser.add_argument("--no-wake", action="store_true",
                        help="do not run caffeinate -u to wake the display")
    args = parser.parse_args()

    for label, path in (("APK", args.apk), ("android-root", args.android_root),
                        ("runtime", args.runtime)):
        if not os.path.exists(path):
            raise SystemExit(f"{label} not found: {path}")
    for path in (args.sdk_loader, args.sdk_plugin):
        if not os.path.isfile(path):
            raise SystemExit(f"Missing SDK image: {path} (see sdk-android/README.md)")
    if ":" in args.sdk_plugin:
        raise SystemExit("SDK plugin path cannot contain ':'")
    staged_lua = stage_fixture_lua(args.android_root)
    log_path = args.log
    try:
        os.unlink(log_path)
    except OSError:
        pass

    env = sdk_runtime_env(args.sdk_loader, [args.sdk_plugin])

    caffeinate = None
    if not args.no_wake:
        caffeinate = subprocess.Popen(
            ["caffeinate", "-u", "-t", str(int(args.menu_timeout + args.game_timeout + 30))],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        time.sleep(2)

    logf = open(log_path, "wb")
    proc = subprocess.Popen(
        [args.runtime, "--apk", args.apk, "--android-root", args.android_root],
        stdin=subprocess.PIPE, stdout=logf, stderr=subprocess.STDOUT, env=env,
    )
    ok = False
    try:
        try:
            result = drive_to_gameplay(
                proc, log_path, args.menu_timeout, args.game_timeout)
        except RuntimeError as exc:
            raise SystemExit(str(exc))

        text = read_log(log_path)
        popup = "closed" if re.search(
            r"\[DST_ANDROID_FIXTURE\]\s+POPUP_CLOSE\ttrue", text) else "not-shown"
        print("enter-game OK: screen=%s player=spawned popup=%s gameplay=entered"
              % (result, popup))
        ok = True
    finally:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except Exception:
            pass
        logf.close()
        if caffeinate is not None:
            try:
                caffeinate.kill()
            except OSError:
                pass
        try:
            os.unlink(staged_lua)
        except OSError:
            pass
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
