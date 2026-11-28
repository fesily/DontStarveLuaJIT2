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
DS_REQUIRE_GAME=1 turns a skip into a failure. ``EP_KEEP_PERSIST=1`` keeps the isolated
``-persistent_storage_root`` on exit for forensics (the profiles and game logs stay there).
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
LATE_FOLDER = "external_pack_late"
LATE_PLUGIN_ID = "ep.late"
PRELUDE_FOLDER = "external_pack_prelude"
PRELUDE_PLUGIN_ID = "ep.prelude"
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
# Late-native fixture + the lower-priority Lua-only pack that depends on it: the
# dependency must order the late native hook before the prelude's bridge face, and the
# export the late module publishes must already be callable there.
TOKEN_LATE_NATIVE = "EP_LATE_NATIVE_ONCE"
TOKEN_LATE_BRIDGE = "EP_LATE_BRIDGE"
TOKEN_PRELUDE = "EP_PRELUDE_BRIDGE"
TOKEN_LATE_EXPORT = "EP_LATE_EXPORT_VISIBLE"
TOKEN_LATE_VALUE = "EP_LATE_VALUE=4243"
# The late package's own AfterModMain pair: the native callback runs before this package's
# Lua face in the same phase, and that Lua face's nested import runs too.
TOKEN_LATE_MODMAIN_NATIVE = "EP_LATE_NATIVE_MODMAIN"
TOKEN_LATE_LUA = "EP_LATE_LUA"
TOKEN_LATE_IMPORT = "EP_LATE_IMPORT"
TOKENS = (TOKEN_NATIVE, TOKEN_DSTMOD, TOKEN_PLUGIN, TOKEN_IMPORT, TOKEN_INJECTOR, TOKEN_GAMELUA,
          TOKEN_RAW_FN, TOKEN_RAW_SAME, TOKEN_RAW_VIEW, TOKEN_RAW_PEN,
          TOKEN_LATE_NATIVE, TOKEN_LATE_BRIDGE, TOKEN_PRELUDE, TOKEN_LATE_EXPORT,
          TOKEN_LATE_VALUE, TOKEN_LATE_MODMAIN_NATIVE, TOKEN_LATE_LUA, TOKEN_LATE_IMPORT)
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
phases = {{ "EarlyNative", "AfterModMain" }}

luajit_plugin_pack = true
plugin_id = "{plugin_id}"

-- Native face of the same package (the module carries behavior only). The Lua
-- priority above stays 100: the two faces are independent.
native = {{}}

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

LATE_MODINFO_TEMPLATE = """\
name = "External Pack Late Probe"
description = "test-only late native face"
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

-- Two STATE faces: the module must not be mapped before the first one, and in
-- AfterModMain its native callback runs before this package's own Lua face.
phases = {{
    {{ phase = "AfterLuaBridge", native = true }},
    {{ phase = "AfterModMain", native = true, lua = true }},
}}
native = {{}}
"""

PRELUDE_MODINFO_TEMPLATE = """\
name = "External Pack Prelude"
description = "test-only Lua-only pack ordered by a top-level dependency"
author = "DontStarveLuaJIT2"
version = "1.0.0"
api_version = 10
dst_compatible = true
dont_starve_compatible = false
reign_of_giants_compatible = false
client_only_mod = {client_only}
server_only_mod = {server_only}
all_clients_require_mod = false
-- Inverse priority: only the top-level dependency can place ep.late first.
priority = 1
depends = {{ "ep.late" }}

luajit_plugin_pack = true
plugin_id = "{plugin_id}"

phases = {{ "AfterLuaBridge" }}
"""

PRELUDE_MAIN_BODY = """\
-- Lua-only bridge face: runs after the late native package it depends on, and must
-- see the export that package published during the same phase. The export is only
-- identified here (a later phase may call it); the point is that the table the state
-- already holds received the late commit.
print("[external_pack_prelude] TOKEN EP_PRELUDE_BRIDGE prelude")
if GameInjector ~= nil and type(GameInjector.DS_EP_LATE_VALUE) == "function" then
    print("[external_pack_prelude] TOKEN EP_LATE_EXPORT_VISIBLE export")
    -- Callable, not merely present: the export the late native package committed during
    -- this same phase answers from the table this state already holds.
    print("[external_pack_prelude] TOKEN EP_LATE_VALUE=4243 call", GameInjector.DS_EP_LATE_VALUE())
else
    print("[external_pack_prelude] MISSING EP_LATE_EXPORT_VISIBLE")
end
"""

LATE_PLUGIN_MAIN_BODY = """\
-- Same-package Lua face at AfterModMain: the host runs this package's native callback for
-- the phase first, then this face. The export the module published must be callable here,
-- and a nested modimport must resolve through this package's own root.
print("[external_pack_late] TOKEN EP_LATE_LUA modmain")
if GameInjector == nil or type(GameInjector.DS_EP_LATE_VALUE) ~= "function" then
    error("late Lua face: the module export is not on this state's GameInjector table")
end
if GameInjector.DS_EP_LATE_VALUE() ~= 4243 then
    error("late Lua face: the module export answered the wrong value")
end
modimport("scripts/late_extra")
"""

LATE_EXTRA_BODY = """\
-- Nested modimport of the late package's Lua face.
print("[external_pack_late] TOKEN EP_LATE_IMPORT import")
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


def late_native_module() -> Optional[Path]:
    value = os.environ.get("EP_LATE_NATIVE_MODULE", "").strip()
    if not value:
        return None
    candidate = Path(value)
    return candidate if candidate.is_file() else None


def generate_late_mod(dest: Path, *, client_only: bool, module: Path) -> None:
    if dest.exists():
        shutil.rmtree(dest, ignore_errors=True)
    dest.mkdir(parents=True)
    (dest / "modinfo.lua").write_text(
        LATE_MODINFO_TEMPLATE.format(
            client_only="true" if client_only else "false",
            server_only="false" if client_only else "true",
            plugin_id=LATE_PLUGIN_ID,
        ),
        encoding="utf-8",
    )
    shutil.copy2(module, dest / f"plugin_late{platform_module_ext()}")
    (dest / "plugin_main.lua").write_text(LATE_PLUGIN_MAIN_BODY, encoding="utf-8")
    (dest / "scripts").mkdir()
    (dest / "scripts" / "late_extra.lua").write_text(LATE_EXTRA_BODY, encoding="utf-8")


def generate_prelude_mod(dest: Path, *, client_only: bool) -> None:
    if dest.exists():
        shutil.rmtree(dest, ignore_errors=True)
    dest.mkdir(parents=True)
    (dest / "modinfo.lua").write_text(
        PRELUDE_MODINFO_TEMPLATE.format(
            client_only="true" if client_only else "false",
            server_only="false" if client_only else "true",
            plugin_id=PRELUDE_PLUGIN_ID,
        ),
        encoding="utf-8",
    )
    (dest / "plugin_main.lua").write_text(PRELUDE_MAIN_BODY, encoding="utf-8")


def generate_lifecycle_packs(game_dir: Path, *, client_only: bool) -> bool:
    """The late-native fixture and the Lua-only pack that depends on it."""
    module = late_native_module()
    if module is None:
        return False
    generate_late_mod(game_dir / "mods" / LATE_FOLDER, client_only=client_only, module=module)
    generate_prelude_mod(game_dir / "mods" / PRELUDE_FOLDER, client_only=client_only)
    return True


def remove_lifecycle_packs(game_dir: Path) -> None:
    for folder in (LATE_FOLDER, PRELUDE_FOLDER):
        shutil.rmtree(game_dir / "mods" / folder, ignore_errors=True)


def first_index(lines: list[str], token: str) -> int:
    for index, line in enumerate(lines):
        if token in line:
            return index
    return -1


STATE_MARKER = re.compile(r"\[plugin\] state id=(\d+) (bridge|modmain)")


def assert_state_segments(lines: list[str], stage: str) -> bool:
    """Per Lua state, from the host's own monotonic id.

    The host prints one `state id=N bridge` line when it dispatches AfterLuaBridge and one
    `state id=N modmain` line when it dispatches AfterModMain, both before running that
    phase's faces. A state's segment runs from its bridge line to the next state's bridge
    line, so the bridge faces of state N precede its own DST modmain, and every entry point
    of the phase runs exactly once. A state that never runs our mod's modmain (the
    front-end state) has no modmain line and must contain no AfterModMain entry point.
    """
    marks = [(index, int(match.group(1)), match.group(2))
             for index, line in enumerate(lines)
             for match in [STATE_MARKER.search(line)] if match]
    if not marks:
        print(f"[ep] FAIL: {stage}: the host logged no state ids", file=sys.stderr)
        return False
    ids = [mark[1] for mark in marks]
    if ids != sorted(ids):
        print(f"[ep] FAIL: {stage}: state ids are not monotonic ({ids})", file=sys.stderr)
        return False
    bridge_ids = [mark[1] for mark in marks if mark[2] == "bridge"]
    modmain_ids = [mark[1] for mark in marks if mark[2] == "modmain"]
    if len(set(bridge_ids)) != len(bridge_ids) or len(set(modmain_ids)) != len(modmain_ids):
        print(f"[ep] FAIL: {stage}: a state dispatched a phase twice "
              f"(bridge={bridge_ids} modmain={modmain_ids})", file=sys.stderr)
        return False
    if not set(modmain_ids) <= set(bridge_ids):
        print(f"[ep] FAIL: {stage}: a modmain dispatch has no bridge dispatch "
              f"(bridge={bridge_ids} modmain={modmain_ids})", file=sys.stderr)
        return False
    ok = True
    starts = [(index, state) for index, state, phase in marks if phase == "bridge"]
    for position, (start, state) in enumerate(starts):
        end = starts[position + 1][0] if position + 1 < len(starts) else len(lines)
        segment = lines[start:end]
        counts = count_tokens(segment)
        bridge_expected = {TOKEN_LATE_BRIDGE: 1, TOKEN_PRELUDE: 1, TOKEN_LATE_EXPORT: 1,
                           TOKEN_LATE_VALUE: 1}
        for token, want in bridge_expected.items():
            if counts[token] != want:
                print(f"[ep] FAIL: {stage}: state {state} ran {token} {counts[token]} "
                      f"time(s) in its bridge phase, expected {want}", file=sys.stderr)
                ok = False
        has_modmain = state in modmain_ids
        modmain_expected = ({TOKEN_DSTMOD: 1, TOKEN_PLUGIN: 1, TOKEN_IMPORT: 1,
                             TOKEN_LATE_MODMAIN_NATIVE: 1, TOKEN_LATE_LUA: 1,
                             TOKEN_LATE_IMPORT: 1} if has_modmain
                            else {TOKEN_DSTMOD: 0, TOKEN_PLUGIN: 0, TOKEN_IMPORT: 0,
                                  TOKEN_LATE_MODMAIN_NATIVE: 0, TOKEN_LATE_LUA: 0,
                                  TOKEN_LATE_IMPORT: 0})
        for token, want in modmain_expected.items():
            if counts[token] != want:
                print(f"[ep] FAIL: {stage}: state {state} ran {token} {counts[token]} "
                      f"time(s) in its modmain phase, expected {want}", file=sys.stderr)
                ok = False
        if has_modmain:
            prelude = first_index(segment, TOKEN_PRELUDE)
            first_dst = first_index(segment, TOKEN_DSTMOD)
            if prelude < 0 or first_dst < 0 or not (prelude < first_dst):
                print(f"[ep] FAIL: {stage}: state {state}: the bridge face did not run "
                      f"before this state's DST modmain", file=sys.stderr)
                ok = False
    return ok


def assert_lifecycle_order(lines: list[str], stage: str, with_lifecycle: bool) -> bool:
    """Bridge phase before any DST modmain; dependency order; export visibility."""
    if not with_lifecycle:
        return True
    counts = count_tokens(lines)
    ok = True
    if counts[TOKEN_LATE_NATIVE] != 1:
        print(f"[ep] FAIL: {stage}: late native entry ran {counts[TOKEN_LATE_NATIVE]} time(s)",
              file=sys.stderr)
        ok = False
    if counts[TOKEN_LATE_BRIDGE] < 1 or counts[TOKEN_PRELUDE] != counts[TOKEN_LATE_BRIDGE]:
        print(f"[ep] FAIL: {stage}: late bridge/prelude counts differ ({fmt_counts(counts)})",
              file=sys.stderr)
        ok = False
    if counts[TOKEN_LATE_EXPORT] != counts[TOKEN_PRELUDE]:
        print(f"[ep] FAIL: {stage}: the late export was not visible in every prelude face "
              f"({fmt_counts(counts)})", file=sys.stderr)
        ok = False
    if counts[TOKEN_LATE_VALUE] != counts[TOKEN_PRELUDE]:
        print(f"[ep] FAIL: {stage}: the prelude did not call the late export in every face "
              f"({fmt_counts(counts)})", file=sys.stderr)
        ok = False
    # Same-package phase order: one native callback and one Lua face per DST modmain state,
    # the callback first, and the Lua face's nested import after it.
    if counts[TOKEN_LATE_MODMAIN_NATIVE] != counts[TOKEN_DSTMOD]:
        print(f"[ep] FAIL: {stage}: the late native AfterModMain callback did not run once per "
              f"state ({fmt_counts(counts)})", file=sys.stderr)
        ok = False
    if counts[TOKEN_LATE_LUA] != counts[TOKEN_LATE_MODMAIN_NATIVE]:
        print(f"[ep] FAIL: {stage}: the late Lua face did not run once per native callback "
              f"({fmt_counts(counts)})", file=sys.stderr)
        ok = False
    if counts[TOKEN_LATE_IMPORT] != counts[TOKEN_LATE_LUA]:
        print(f"[ep] FAIL: {stage}: the late Lua face's nested import did not run "
              f"({fmt_counts(counts)})", file=sys.stderr)
        ok = False
    pending_native = 0
    for line in lines:
        if TOKEN_LATE_MODMAIN_NATIVE in line:
            pending_native += 1
        elif TOKEN_LATE_LUA in line:
            if pending_native <= 0:
                print("[ep] FAIL: the late Lua face ran before this package's native "
                      "AfterModMain callback", file=sys.stderr)
                ok = False
                break
            pending_native -= 1
    late = first_index(lines, TOKEN_LATE_BRIDGE)
    prelude = first_index(lines, TOKEN_PRELUDE)
    dstmod = first_index(lines, TOKEN_DSTMOD)
    if late < 0 or prelude < 0 or dstmod < 0:
        print(f"[ep] FAIL: {stage}: missing lifecycle markers "
              f"(late={late} prelude={prelude} dstmod={dstmod})", file=sys.stderr)
        return False
    if not (late < prelude):
        print("[ep] FAIL: the top-level dependency did not order ep.late before the "
              "prelude face", file=sys.stderr)
        ok = False
    if not (prelude < dstmod):
        print("[ep] FAIL: the bridge phase did not run before the first DST modmain",
              file=sys.stderr)
        ok = False
    return ok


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
    flag = "true" if enabled else "false"
    overrides.write_text(
        "return {\n"
        f'  ["{OUR_MOD_FOLDER}"] = {{ enabled = true }},\n'
        f'  ["{FOLDER}"] = {{ enabled = {flag} }},\n'
        f'  ["{LATE_FOLDER}"] = {{ enabled = {flag} }},\n'
        f'  ["{PRELUDE_FOLDER}"] = {{ enabled = {flag} }},\n'
        "}\n",
        encoding="utf-8",
    )


def write_client_profile(
    persist_root: Path, account: str, *, dev: bool, enabled: bool
) -> None:
    save = persist_root / "DoNotStarveTogether" / account / "client_save"
    save.mkdir(parents=True, exist_ok=True)
    flag = "true" if enabled else "false"
    # Our own mod must be enabled too: the C++ host and the mod's dispatch live there.
    entries = ",".join(
        f'["{folder}"]={{enabled={flag},temp_enabled=false,temp_disabled=false,seen_api_version=10}}'
        for folder in (OUR_MOD_FOLDER, FOLDER, LATE_FOLDER, PRELUDE_FOLDER)
    )
    # Concatenate instead of one f-string: an escaped `}}` in an f-string is easy to get
    # wrong, and an unbalanced table makes the engine ignore the profile silently (the
    # injector logs the parse error, but the harness would look like "no mods enabled").
    body = (
        "return {disable_special_event_warning=false,known_api_version=10,known_mods={"
        + entries
        + "}}\n"
    )
    assert body.count("{") == body.count("}"), body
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
    lifecycle = False
    try:
        generate_mod(mod, client_only=False, with_native=with_native)
        generated = True
        lifecycle = generate_lifecycle_packs(game_dir, client_only=False)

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
            if not assert_lifecycle_order(list(enabled.logs.lines), "server enabled run",
                                          lifecycle):
                return 1
            if not assert_state_segments(list(enabled.logs.lines), "server enabled run"):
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
        remove_lifecycle_packs(game_dir)
        keep = os.environ.get("EP_KEEP_PERSIST", "").strip() == "1"
        if keep:
            print(f"[ep] kept persist root: {persist_root}", file=sys.stderr)
        else:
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
    lifecycle = False
    proc: Optional[ClientProc] = None
    try:
        generate_mod(mod, client_only=True, with_native=with_native)
        generated = True
        lifecycle = generate_lifecycle_packs(game_dir, client_only=True)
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
        if not assert_lifecycle_order(list(proc.logs.lines), "client run", lifecycle):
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
        remove_lifecycle_packs(game_dir)
        keep = os.environ.get("EP_KEEP_PERSIST", "").strip() == "1"
        if keep:
            print(f"[ep] kept persist root: {persist_root}", file=sys.stderr)
        else:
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
