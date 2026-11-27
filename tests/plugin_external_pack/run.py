#!/usr/bin/env python3
"""Real-game external-pack harness: one mod directory == one plugin.

Usage: ``run.py --role server|client [--with-native]``. The package is generated
from the ``tests/fixtures/external_pack_mod`` template so the same root layout
(modinfo + plugin_main.lua + modmain.lua + scripts/ + optional native module) is
exercised end to end. Native admission comes from the startup profile only: a
real ``modoverrides.lua`` (server) or ``client_save/modindex(_dev)`` (client)
under an isolated ``-persistent_storage_root``. ``-force_enable_mods=`` is passed
empty on purpose — a force-enable must not be able to grant the native entry.

Counts come from marker lines printed by four independent entry points, so a
double execution or a silently skipped entry is visible:

  EP_NATIVE_ONCE  native module load()           (EarlyNative, once)
  EP_DSTMOD_ONCE  modmain.lua                    (DST, once)
  EP_PLUGIN_ONCE  plugin_main.lua                (Lua PluginHost, once)
  EP_IMPORT_ONCE  plugin_main's nested modimport (once)

Exit codes: 0 PASS, 1 FAIL, 2 SKIP, mapped by harness.skip.map_exit so
DS_REQUIRE_GAME=1 turns a skip into a failure.
"""

from __future__ import annotations

import argparse
import base64
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from pathlib import Path
from typing import Optional

SELF = Path(__file__).resolve().parent
TESTS_DIR = SELF.parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from harness.cluster import remove_persist_tree, write_offline_cluster  # noqa: E402
from harness.game_dir import find_client_exe, resolve_game_dir  # noqa: E402
from harness.inject_env import build_inject_env  # noqa: E402
from harness.launch import DedicatedProc  # noqa: E402
from harness.logs import LogWatcher, safe_print  # noqa: E402
from harness.skip import map_exit, skip_code  # noqa: E402

ROOT = Path(os.environ.get("REPO_ROOT", TESTS_DIR.parent))
FOLDER = "external_pack_probe"
PLUGIN_ID = "ep.probe"
CLUSTER = "DsExternalPack"
SHARD = "Master"
SERVER_PORT = 12011

# Our own mod must be loaded too: the Lua PluginHost that runs the pack's
# plugin_main.lua lives in it.
OUR_MOD_FOLDER = "DontStarveLuaJit2"

TOKEN_NATIVE = "EP_NATIVE_ONCE"
TOKEN_DSTMOD = "EP_DSTMOD_ONCE"
TOKEN_PLUGIN = "EP_PLUGIN_ONCE"
TOKEN_IMPORT = "EP_IMPORT_ONCE"
TOKEN_INJECTOR = "EP_INJECTOR"
TOKEN_GAMELUA = "EP_GAMELUA"
TOKEN_RAW_FN = "EP_RAW_FN"
TOKEN_RAW_SAME = "EP_RAW_SAME"
TOKEN_RAW_VIEW = "EP_RAW_VIEW"
TOKEN_RAW_PEN = "EP_RAW_PEN"
TOKENS = (TOKEN_NATIVE, TOKEN_DSTMOD, TOKEN_PLUGIN, TOKEN_IMPORT, TOKEN_INJECTOR, TOKEN_GAMELUA,
          TOKEN_RAW_FN, TOKEN_RAW_SAME, TOKEN_RAW_VIEW, TOKEN_RAW_PEN)
# Plain marker tokens that must accompany every Lua face (the injected tables use the
# "\ttable:" needle above; the raw accessor checks are unconditional marker lines).
RAW_TOKENS = (TOKEN_RAW_FN, TOKEN_RAW_SAME, TOKEN_RAW_VIEW, TOKEN_RAW_PEN)
# Tokens that must be followed by a Lua table rendering ("table: 0x..."): the host-granted
# GameInjector/GameLuaInjector objects, not a placeholder value.
TABLE_TOKENS = (TOKEN_INJECTOR, TOKEN_GAMELUA)

MODINFO_TEMPLATE = """\
name = "External Pack Probe"
description = "test-only external pack"
author = "DontStarveLuaJIT2"
version = "1.0.0"
api_version = 10
dst_compatible = true
dont_starve_compatible = false
reign_of_giants_compatible = false
client_only_mod = {client_only}
server_only_mod = {server_only}
all_clients_require_mod = false
priority = 100

luajit_plugin_pack = true
plugin_id = "{plugin_id}"

-- Native face of the same package (the module carries behavior only). The Lua
-- priority above stays 100: the two faces are independent.
native = {{
    phases = "EarlyNative",
    priority = 10,
    support_reload = false,
}}

when = function(ctx)
    -- Host grant: both injector tables reach when()/can_load() for external packs.
    return ctx ~= nil and ctx.injector ~= nil and ctx.game_lua_injector ~= nil
end
"""

DSTMOD_BODY = """\
-- DST entry (game-owned): exactly once, never loaded by the Lua PluginHost.
print("[external_pack_probe] TOKEN EP_DSTMOD_ONCE modmain")
"""

PLUGIN_MAIN_BODY = """\
-- Lua face (Lua PluginHost): exactly once. The host-granted injector tables are raw globals
-- in this env; print() renders a table as "table: 0x..." so the harness can pin the type
-- without needing type()/tostring() in the pack env.
print("[external_pack_probe] TOKEN EP_PLUGIN_ONCE plugin_main")
print("[external_pack_probe] TOKEN EP_INJECTOR", GameInjector)
print("[external_pack_probe] TOKEN EP_GAMELUA", GameLuaInjector)
-- The pack env's parent is its surface face: GLOBAL is that proxy and rawget/rawset are the
-- surface wrappers installed by the shared declared/installer bundle.
if rawget ~= nil then print("[external_pack_probe] TOKEN EP_RAW_FN") end
if rawget ~= nil and rawget == GLOBAL.rawget then print("[external_pack_probe] TOKEN EP_RAW_SAME") end
if rawget ~= nil and rawget(GLOBAL, "jit") == jit then
    print("[external_pack_probe] TOKEN EP_RAW_VIEW")
end
if rawget ~= nil and rawget(GLOBAL, "_G") ~= nil then
    print("[external_pack_probe] TOKEN EP_RAW_PEN")
end
modimport("scripts/extra")
"""

EXTRA_BODY = """\
-- Nested modimport of the Lua face.
print("[external_pack_probe] TOKEN EP_IMPORT_ONCE import")
"""

READY_MARKERS = (
    "Telling Client our new session identifier",
    "WorldSim::SimThread::Main() complete",
)

FAULT_MARKERS = ("Access violation", "EXCEPTION_ACCESS_VIOLATION", "pure virtual")


def platform_module_ext() -> str:
    if sys.platform.startswith("win"):
        return ".dll"
    if sys.platform == "darwin":
        return ".dylib"
    return ".so"


def native_module() -> Optional[Path]:
    value = os.environ.get("EP_NATIVE_MODULE", "").strip()
    if not value:
        return None
    candidate = Path(value)
    return candidate if candidate.is_file() else None


def generate_mod(dest: Path, *, client_only: bool, with_native: bool) -> None:
    if dest.exists():
        shutil.rmtree(dest, ignore_errors=True)
    dest.mkdir(parents=True)
    (dest / "modinfo.lua").write_text(
        MODINFO_TEMPLATE.format(
            client_only="true" if client_only else "false",
            server_only="false" if client_only else "true",
            plugin_id=PLUGIN_ID,
        ),
        encoding="utf-8",
    )
    (dest / "modmain.lua").write_text(DSTMOD_BODY, encoding="utf-8")
    (dest / "plugin_main.lua").write_text(PLUGIN_MAIN_BODY, encoding="utf-8")
    (dest / "scripts").mkdir()
    (dest / "scripts" / "extra.lua").write_text(EXTRA_BODY, encoding="utf-8")
    if with_native:
        module = native_module()
        if module is None:
            raise RuntimeError("--with-native needs EP_NATIVE_MODULE=<built module>")
        # The file name deliberately differs from the normalized plugin id
        # (ep.probe -> ep_probe): only the root module count and the manifest
        # identity matter.
        shutil.copy2(module, dest / f"plugin_probe{platform_module_ext()}")


def count_tokens(lines: list[str]) -> dict[str, int]:
    counts = {name: 0 for name in TOKENS}
    for line in lines:
        for name in TOKENS:
            needle = name + "\ttable:" if name in TABLE_TOKENS else name
            if needle in line:
                counts[name] += 1
    return counts


def fmt_counts(counts: dict[str, int]) -> str:
    return " ".join(f"{k}={v}" for k, v in counts.items())


def assert_counts(counts: dict[str, int], with_native: bool, stage: str) -> bool:
    """Counts are per entry point, not one shared total.

    A dedicated boot executes each DST mod script once per Lua state (the
    front-end/scripts state and then the shard state), and the Lua face follows
    the game: exactly one plugin_main execution and one nested modimport per
    modmain execution, never more, never fewer. That pairing is the contract
    this project owns; the DST-owned modmain total is only required to be >= 1.
    The native EarlyNative entry belongs to the process and must run once.
    """
    native_expected = 1 if with_native else 0
    ok = True
    if counts[TOKEN_NATIVE] != native_expected:
        print(f"[ep] FAIL: {stage}: native entry ran {counts[TOKEN_NATIVE]} time(s), "
              f"expected {native_expected}", file=sys.stderr)
        ok = False
    if counts[TOKEN_DSTMOD] < 1:
        print(f"[ep] FAIL: {stage}: DST never ran modmain.lua ({fmt_counts(counts)})",
              file=sys.stderr)
        return False
    if counts[TOKEN_PLUGIN] != counts[TOKEN_DSTMOD] or counts[TOKEN_IMPORT] != counts[TOKEN_DSTMOD]:
        print(f"[ep] FAIL: {stage}: Lua face must run once per modmain state "
              f"({fmt_counts(counts)})", file=sys.stderr)
        ok = False
    for token in TABLE_TOKENS + RAW_TOKENS:
        if counts[token] != counts[TOKEN_PLUGIN]:
            print(f"[ep] FAIL: {stage}: {token} was not a game table once per Lua face "
                  f"({fmt_counts(counts)})", file=sys.stderr)
            ok = False
    return ok


def klei_persistent_string(body: str) -> bytes:
    """Klei persistent-string container: header + 'D' + base64(zlib(encoded body))."""
    payload = zlib.compress(body.encode("utf-8"))
    head = struct.pack("<qii", 0x1000000001, len(body.encode("utf-8")), len(payload))
    return b"KLEI     1D" + base64.b64encode(head + payload)


def write_server_profiles(persist_root: Path, enabled: bool) -> None:
    write_offline_cluster(persist_root, CLUSTER, SHARD, SERVER_PORT)
    overrides = persist_root / "DoNotStarveTogether" / CLUSTER / SHARD / "modoverrides.lua"
    # Our own mod carries the Lua PluginHost; without it the pack's Lua face can
    # never run. Its enablement is a normal profile entry, not -force_enable_mods.
    overrides.write_text(
        "return {\n"
        f'  ["{OUR_MOD_FOLDER}"] = {{ enabled = true }},\n'
        f'  ["{FOLDER}"] = {{ enabled = {"true" if enabled else "false"} }},\n'
        "}\n",
        encoding="utf-8",
    )


def write_client_profile(
    persist_root: Path, account: str, *, dev: bool, enabled: bool
) -> None:
    save = persist_root / "DoNotStarveTogether" / account / "client_save"
    save.mkdir(parents=True, exist_ok=True)
    body = (
        "return {disable_special_event_warning=false,known_api_version=10,known_mods={"
        f'["{FOLDER}"]={{enabled={"true" if enabled else "false"},temp_enabled=false,'
        "temp_disabled=false,seen_api_version=10}}}\n"
    )
    payload = klei_persistent_string(body)
    # The engine picks modindex/modindex_dev from its own build branch, while the
    # injector reads the branch it sees (AppVersionDevPatch forces dev). A real
    # user has both files; write both so the game enables the mod and the native
    # admission reads the very same record.
    for name in ("modindex", "modindex_dev"):
        (save / name).write_bytes(payload)


def active_account() -> Optional[str]:
    """The account directory DST uses under a persistent storage root.

    DST names it from the active user (not necessarily the Steam account id), so
    the harness takes the account directory the real client_save tree already
    uses: the same value the isolated root will get. Steam's loginusers.vdf is
    only a fallback for a machine that never ran the client.
    """
    base = Path(os.environ.get("KLEI_ROOT", Path.home() / ".klei" / "DoNotStarveTogether"))
    if base.is_dir():
        found = [
            entry
            for entry in base.iterdir()
            if entry.is_dir() and entry.name.isdigit() and (entry / "client_save").is_dir()
        ]
        if found:
            return max(found, key=lambda p: (p / "client_save").stat().st_mtime).name
    for vdf in (
        Path.home() / ".steam" / "debian-installation" / "config" / "loginusers.vdf",
        Path.home() / ".steam" / "steam" / "config" / "loginusers.vdf",
    ):
        if not vdf.is_file():
            continue
        try:
            text = vdf.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        match = re.search(r'"\s*(7656119\d{10})\s*"', text)
        if match:
            return str(int(match.group(1)) - 76561197960265728)
    return None


def wait_for(read_lines, predicate, timeout: float, alive) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate(read_lines()):
            return True
        if alive is not None and not alive():
            return False
        time.sleep(0.5)
    return False


def run_server(game_dir: Path, with_native: bool) -> int:
    persist_root = Path(tempfile.mkdtemp(prefix="ds_external_pack_"))
    mod = game_dir / "mods" / FOLDER
    timeout = float(os.environ.get("EP_T_WORLD", "300"))
    generated = False
    try:
        generate_mod(mod, client_only=False, with_native=with_native)
        generated = True

        # Enabled scenario (profile authorises the native entry + the Lua face).
        write_server_profiles(persist_root, enabled=True)
        enabled = DedicatedProc()
        enabled.start(game_dir, persist_root, CLUSTER, SHARD, force_mods="")
        try:
            ready = wait_for(
                lambda: list(enabled.logs.lines),
                lambda lines: all(count_tokens(lines)[t] for t in (TOKEN_DSTMOD, TOKEN_PLUGIN))
                and any(marker in line for line in lines for marker in READY_MARKERS),
                timeout,
                enabled.alive,
            )
            counts = count_tokens(enabled.logs.lines)
            print(f"[ep] server enabled run: {fmt_counts(counts)}")
            if not ready:
                print("[ep] FAIL: server never reached world ready", file=sys.stderr)
                return 1
            if not assert_counts(counts, with_native, "server enabled run"):
                return 1
            if any(marker in line for line in enabled.logs.lines for marker in FAULT_MARKERS):
                print("[ep] FAIL: fault during the enabled run", file=sys.stderr)
                return 1
        finally:
            enabled.stop()

        # Disabled restart: every entry point runs zero times.
        write_server_profiles(persist_root, enabled=False)
        disabled = DedicatedProc()
        disabled.start(game_dir, persist_root, CLUSTER, SHARD, force_mods="")
        try:
            disabled_ready = wait_for(
                lambda: list(disabled.logs.lines),
                lambda lines: any(marker in line for line in lines for marker in READY_MARKERS),
                timeout,
                disabled.alive,
            )
            if not disabled_ready:
                print("[ep] FAIL: disabled server never reached world ready", file=sys.stderr)
                return 1
            counts = count_tokens(disabled.logs.lines)
            print(f"[ep] server disabled run: {fmt_counts(counts)}")
            if any(counts.values()):
                print(f"[ep] FAIL: disabled run executed an entry point: {fmt_counts(counts)}",
                      file=sys.stderr)
                return 1
            # The Lua host still runs (our own mod is enabled), but this round's
            # admission table must be empty: the disabled mod never enters it and
            # the read exports refuse it.
            admission = [
                line for line in disabled.logs.lines
                if "plugin-discover] admission bound=" in line
            ]
            if not admission or "bound=0" not in admission[-1]:
                print("[ep] FAIL: disabled run still admitted the pack "
                      f"({admission[-1] if admission else 'no admission line'})", file=sys.stderr)
                return 1
            if any(marker in line for line in disabled.logs.lines for marker in FAULT_MARKERS):
                print("[ep] FAIL: fault during the disabled run", file=sys.stderr)
                return 1
        finally:
            disabled.stop()
        return 0
    finally:
        if generated:
            shutil.rmtree(mod, ignore_errors=True)
        remove_persist_tree(persist_root)


class ClientProc:
    def __init__(self, game_dir: Path, persist_root: Path) -> None:
        exe = find_client_exe(game_dir)
        if exe is None:
            raise RuntimeError("client binary not found")
        appid = game_dir / "bin64" / "steam_appid.txt"
        if not appid.exists():
            appid.write_text("322330", encoding="utf-8")
        cmd = [str(exe), "-offline", "-persistent_storage_root", str(persist_root)]
        env = os.environ.copy()
        env.update(build_inject_env(game_dir, extra={"AppVersionDevPatch": "1"}))
        safe_print(f"[ep] client: {' '.join(cmd)}")
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            cwd=str(game_dir / "bin64"),
            env=env,
            text=False,
        )
        self.logs = LogWatcher()
        self.logs.attach_stdout(self.proc)
        self.logs.watch_file(game_dir / "bin64" / "DontStarveInjector_client.log")

    def alive(self) -> bool:
        return self.proc.poll() is None

    def stop(self) -> None:
        if self.proc.poll() is not None:
            return
        for shutdown in (self.proc.terminate, self.proc.kill):
            try:
                shutdown()
                self.proc.wait(timeout=20)
                return
            except (subprocess.TimeoutExpired, OSError):
                continue


def run_client(game_dir: Path, with_native: bool) -> int:
    if find_client_exe(game_dir) is None:
        return skip_code("no DST client binary")
    account = active_account()
    if account is None:
        return skip_code("cannot determine the active DST account directory")
    dev = True  # start_client sets AppVersionDevPatch=1; both files are written
    persist_root = Path(tempfile.mkdtemp(prefix="ds_external_pack_client_"))
    mod = game_dir / "mods" / FOLDER
    generated = False
    proc: Optional[ClientProc] = None
    try:
        generate_mod(mod, client_only=True, with_native=with_native)
        generated = True
        # The harness always runs the client with AppVersionDevPatch=1, so the
        # effective branch is dev and the profile the injector reads is dev.
        write_client_profile(persist_root, account, dev=True, enabled=True)
        proc = ClientProc(game_dir, persist_root)
        timeout = float(os.environ.get("EP_T_WORLD", "300"))
        ready = wait_for(
            lambda: list(proc.logs.lines),
            lambda lines: all(count_tokens(lines)[t] for t in (TOKEN_DSTMOD, TOKEN_PLUGIN)),
            timeout,
            proc.alive,
        )
        # The native EarlyNative entry runs before the Lua faces; once the Lua
        # faces are in, give the native marker a moment to have been flushed.
        if ready:
            time.sleep(1.0)
        counts = count_tokens(proc.logs.lines)
        print(f"[ep] client run (dev={dev}): {fmt_counts(counts)}")
        if not ready:
            print("[ep] FAIL: client mod never ran", file=sys.stderr)
            return 1
        if not assert_counts(counts, with_native, "client run"):
            return 1
        proc.stop()
        proc = None

        # Disabled restart: the profile no longer enables the pack. Nothing in
        # it may run (native or Lua), and this round's admission table is empty.
        write_client_profile(persist_root, account, dev=True, enabled=False)
        proc = ClientProc(game_dir, persist_root)
        disabled_ready = wait_for(
            lambda: list(proc.logs.lines),
            lambda lines: any(
                "plugin-discover] admission bound=" in line for line in lines
            ),
            timeout,
            proc.alive,
        )
        time.sleep(1.0)
        disabled_counts = count_tokens(proc.logs.lines)
        print(f"[ep] client disabled run: {fmt_counts(disabled_counts)}")
        if not disabled_ready:
            print("[ep] FAIL: client disabled run produced no admission line",
                  file=sys.stderr)
            return 1
        if any(disabled_counts.values()):
            print("[ep] FAIL: disabled run executed an entry point: "
                  f"{fmt_counts(disabled_counts)}", file=sys.stderr)
            return 1
        admission = [
            line for line in proc.logs.lines
            if "plugin-discover] admission bound=" in line
        ]
        if not admission or "bound=0" not in admission[-1]:
            print("[ep] FAIL: disabled run still admitted the pack "
                  f"({admission[-1] if admission else 'no admission line'})", file=sys.stderr)
            return 1
        if any(marker in line for line in proc.logs.lines for marker in FAULT_MARKERS):
            print("[ep] FAIL: fault during the disabled run", file=sys.stderr)
            return 1
        return 0
    finally:
        if proc is not None:
            proc.stop()
        if generated:
            shutil.rmtree(mod, ignore_errors=True)
        remove_persist_tree(persist_root)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="external pack real-game harness")
    parser.add_argument("--role", choices=("server", "client"), required=True)
    parser.add_argument(
        "--with-native",
        action="store_true",
        help="also ship the real test native module at the pack root",
    )
    args = parser.parse_args(argv)

    game_dir = resolve_game_dir()
    if game_dir is None:
        return map_exit(skip_code("no DST install (set GAME_DIR)"))
    if args.with_native and native_module() is None:
        print("[ep] FAIL: --with-native needs EP_NATIVE_MODULE=<built module>", file=sys.stderr)
        return 1
    code = (
        run_server(game_dir, args.with_native)
        if args.role == "server"
        else run_client(game_dir, args.with_native)
    )
    return map_exit(code)


if __name__ == "__main__":
    raise SystemExit(main())
