#!/usr/bin/env python3
"""L-C: automated client inject smoke (Phase-1).

Spec: docs/superpowers/specs/2026-08-03-client-inject-smoke-design.md

Default mode: P1b = offline dedicated (LGPluginTest) + steam client with
stress_test_bot (loopback auto-connect + spawn) + plugin_lc_probe tokens.

Exit codes:
  0 PASS
  1 FAIL
  2 SKIP (no game / client binary)
"""

from __future__ import annotations

import argparse
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Callable, List, Optional, Set


ROOT = Path(os.environ.get("REPO_ROOT", Path(__file__).resolve().parents[2]))
SELF = Path(__file__).resolve().parent
PROBE_SRC = SELF / "probe_mod"
STRESS_SRC = ROOT / "tests" / "stress_test_mod"

TESTS_DIR = SELF.parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from harness.cluster import remove_persist_tree, write_offline_cluster  # noqa: E402
from harness.ports import free_udp_port  # noqa: E402
from harness.logs import safe_print  # noqa: E402
# Real binaries only: ``Mod/install_linux.sh`` leaves an LD_PRELOAD wrapper under
# the shipped name and the ELF as ``<name>_1``. Launching the wrapper would keep
# the game alive as its child after stop() kills the script, and the leaked
# client then holds the cluster's UDP port for every later game test.
from harness.game_dir import find_client_exe  # noqa: E402

# Child output is decoded with errors="replace"; a legacy console code page
# (GBK) cannot encode the resulting U+FFFD, and killing the reader thread would
# stop draining the pipe until the game blocks on write. Make every print lossy
# instead of fatal.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(errors="replace")
    except (AttributeError, ValueError, OSError):
        pass

T_INJECT = float(os.environ.get("LC_T_INJECT", os.environ.get("LG_T_INJECT", "90")))
T_WORLD = float(os.environ.get("LC_T_WORLD", os.environ.get("LG_T_WORLD", "300")))
T_HOLD = float(os.environ.get("LC_T_HOLD", os.environ.get("LG_T_HOLD", "30")))
T_HOST = float(os.environ.get("LC_T_HOST", "120"))
T_SHUTDOWN = float(os.environ.get("LC_T_SHUTDOWN", "60"))
T_DEDICATED_READY = float(os.environ.get("LC_T_DEDICATED_READY", "180"))

FATAL_PATTERNS = (
    "Access violation",
    "EXCEPTION_ACCESS_VIOLATION",
    "Fatal Error",
    "pure virtual",
)

TOKEN_PREFIX = "[lc_probe] TOKEN "

# Injector log lines verify bootstrap without granting its API to the probe mod.
# Every needle of one entry has to appear on the same line.
#
# This harness injects mod-locally and does not install the project Mod, so no
# `ds_luajit_installer` env exists and the native plan's Lua faces stay dormant
# (they run inside the installer env). Native plugin loading is the evidence
# available here; it proves the plugin host mapped and started core.vm.
INJECT_LOG_MARKERS = (
    ("LG_CLIENT_INJECT_OK", ("[core.vm]", "signature + ReplaceLuaModule OK")),
    ("LG_CLIENT_PLUGINS_OK", ("[DynamicPluginLoader] loaded:", "plugin_core_vm")),
)


def eprint(*args: object) -> None:
    print(*args, file=sys.stderr)


def resolve_game_dir() -> Optional[Path]:
    env = os.environ.get("DST_GAME_DIR") or os.environ.get("GAME_DIR")
    if env:
        p = Path(env)
        if p.exists():
            return p
    defaults = [
        Path(r"C:\Program Files (x86)\Steam\steamapps\common\Don't Starve Together"),
        Path(r"C:\Program Files\Steam\steamapps\common\Don't Starve Together"),
        Path.home() / ".steam/steam/steamapps/common/Don't Starve Together",
        Path("/root/server_dst"),
    ]
    for d in defaults:
        if d.exists():
            return d
    return None


def find_server_exe(game_dir: Path) -> Optional[Path]:
    for name in (
        "dontstarve_dedicated_server_nullrenderer_x64.exe",
        "dontstarve_dedicated_server_nullrenderer_x64",
        "dontstarve_dedicated_server_nullrenderer_x64_1",
    ):
        p = game_dir / "bin64" / name
        if p.exists():
            return p
    return None


def ensure_steam_appid(game_dir: Path) -> None:
    """Write ``bin64/steam_appid.txt`` when absent (README: non-Steam launch).

    The harness starts the client binary directly, so no parent Steam process
    supplies the app id; without this file ``SteamAPI_Init`` fails and the game
    logs "Steam doesn't seem to be running" and exits before loading any mod.
    """
    appid = game_dir / "bin64" / "steam_appid.txt"
    if appid.exists():
        return
    try:
        appid.write_text("322330", encoding="utf-8")
        print(f"[lc] wrote {appid}")
    except OSError as exc:
        eprint(f"[lc] WARN: cannot write {appid}: {exc}")


def _first_existing(paths: List[Path]) -> Optional[Path]:
    for p in paths:
        if p.exists():
            return p
    return None


def build_inject_env(game_dir: Path, extra: Optional[dict] = None) -> dict:
    """Mod-local Injector bootstrap env (mirror L-G server harness).

    Game bin64 keeps only the inject shell (Winmm / POSIX stub). Real Injector
    is resolved via DS_LUAJIT_INJECTOR from the mod root.
    """
    env: dict = {}

    if sys.platform.startswith("linux"):
        real = _first_existing([ROOT / "Mod" / "libInjector.so"])
        stub = _first_existing(
            [
                ROOT / "Mod" / "bin64" / "linux" / "lib64" / "libInjector.so",
                ROOT / "Mod" / "bin64" / "linux" / "stub" / "libInjector.so",
                ROOT / "Mod" / "bin64" / "linux" / "shell" / "libInjector.so",
                game_dir / "bin64" / "lib64" / "libInjector.so",
            ]
        )
        if stub is not None and real is not None and stub.resolve() == real.resolve():
            stub = game_dir / "bin64" / "lib64" / "libInjector.so"
            if not stub.exists():
                stub = None

        if real is not None:
            env["DS_LUAJIT_INJECTOR"] = str(real)
            print(f"[lc] DS_LUAJIT_INJECTOR={real}")

        preload = stub if stub is not None else real
        if preload is not None:
            env["LD_PRELOAD"] = str(preload)
            lib_dir = str(preload.parent)
            env["LD_LIBRARY_PATH"] = lib_dir + os.pathsep + env.get("LD_LIBRARY_PATH", "")
            kind = "stub" if stub is not None else "real fallback"
            print(f"[lc] LD_PRELOAD={preload} ({kind})")
        else:
            print("[lc] WARN: libInjector.so not found; inject may be missing")
    elif sys.platform == "darwin":
        real = _first_existing([ROOT / "Mod" / "libInjector.dylib"])
        stub = _first_existing(
            [
                ROOT / "Mod" / "bin64" / "osx" / "shell" / "libInjector.dylib",
                ROOT / "Mod" / "bin64" / "osx" / "stub" / "libInjector.dylib",
                game_dir / "bin64" / "libInjector.dylib",
            ]
        )
        if real is not None:
            env["DS_LUAJIT_INJECTOR"] = str(real)
            print(f"[lc] DS_LUAJIT_INJECTOR={real}")
        insert = stub if stub is not None else real
        if insert is not None:
            env["DYLD_INSERT_LIBRARIES"] = str(insert)
            print(f"[lc] DYLD_INSERT_LIBRARIES={insert}")
        else:
            print("[lc] WARN: libInjector.dylib not found; inject may be missing")
    else:
        # Windows: Winmm shell in game bin64; real Injector is mod-local.
        winmm = game_dir / "bin64" / "Winmm.dll"
        winmm_alt = game_dir / "bin64" / "winmm.dll"
        if not winmm.exists() and not winmm_alt.exists():
            print("[lc] WARN: Winmm.dll missing in game bin64; inject shell may be absent")
        real = _first_existing([ROOT / "Mod" / "Injector.dll"])
        if real is not None:
            env["DS_LUAJIT_INJECTOR"] = str(real)
            print(f"[lc] DS_LUAJIT_INJECTOR={real}")
        else:
            print("[lc] WARN: Injector.dll not found at the mod root; inject may be missing")

    if extra:
        env.update(extra)
        for k, v in extra.items():
            print(f"[lc] inject env {k}={v}")
    return env


def ensure_injector(game_dir: Path) -> bool:
    """Stage inject shell into game bin64; keep real Injector mod-local.

    Does NOT copy real Injector.dll into game bin64. Sets up Winmm (Windows) or
    verifies POSIX stub path availability for build_inject_env.
    """
    bin64 = game_dir / "bin64"
    bin64.mkdir(parents=True, exist_ok=True)

    if sys.platform.startswith("win"):
        winmm = bin64 / "Winmm.dll"
        winmm_alt = bin64 / "winmm.dll"
        mod_winmm = _first_existing(
            [
                ROOT / "Mod" / "bin64" / "windows" / "Winmm.dll",
                ROOT / "Mod" / "bin64" / "windows" / "winmm.dll",
            ]
        )
        if not winmm.exists() and not winmm_alt.exists():
            if mod_winmm is None:
                eprint(f"[lc] Winmm shell missing under {bin64} and Mod package")
                return False
            shutil.copy2(mod_winmm, winmm)
            print(f"[lc] installed Winmm.dll shell -> {winmm}")

        # Real Injector lives at the mod root; never staged into game bin64.
        real = _first_existing([ROOT / "Mod" / "Injector.dll"])
        if real is None:
            eprint("[lc] Injector.dll missing at the mod root")
            return False

        # Drop stale game-dir real Injector so Winmm + DS_LUAJIT_INJECTOR is the path.
        stale = bin64 / "Injector.dll"
        if stale.exists() and real.resolve() != stale.resolve():
            try:
                stale.unlink()
                print(f"[lc] removed stale game-dir Injector.dll -> {stale}")
            except OSError as exc:
                eprint(f"[lc] WARN: could not remove stale {stale}: {exc}")

        return True

    if sys.platform.startswith("linux"):
        stub_dst = bin64 / "lib64" / "libInjector.so"
        real = _first_existing([ROOT / "Mod" / "libInjector.so"])
        stub_src = _first_existing(
            [
                ROOT / "Mod" / "bin64" / "linux" / "lib64" / "libInjector.so",
                ROOT / "Mod" / "bin64" / "linux" / "stub" / "libInjector.so",
                ROOT / "Mod" / "bin64" / "linux" / "shell" / "libInjector.so",
            ]
        )
        if not stub_dst.exists() and stub_src is not None:
            stub_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(stub_src, stub_dst)
            print(f"[lc] installed POSIX stub shell -> {stub_dst}")

        if real is None and not stub_dst.exists():
            eprint("[lc] libInjector real/stub missing under Mod package and game bin64")
            return False

        # Remove stale real module at game bin64 root (keep lib64 stub).
        stale = bin64 / "libInjector.so"
        if stale.exists() and (real is None or real.resolve() != stale.resolve()):
            try:
                stale.unlink()
                print(f"[lc] removed stale game-dir libInjector.so -> {stale}")
            except OSError as exc:
                eprint(f"[lc] WARN: could not remove stale {stale}: {exc}")
        return True

    if sys.platform == "darwin":
        real = _first_existing([ROOT / "Mod" / "libInjector.dylib"])
        stub = _first_existing(
            [
                ROOT / "Mod" / "bin64" / "osx" / "shell" / "libInjector.dylib",
                ROOT / "Mod" / "bin64" / "osx" / "stub" / "libInjector.dylib",
                bin64 / "libInjector.dylib",
            ]
        )
        if real is None and stub is None:
            eprint("[lc] libInjector.dylib missing under Mod package and game bin64")
            return False
        return True

    eprint(f"[lc] unsupported platform for ensure_injector: {sys.platform}")
    return False


def install_mod_tree(src: Path, dst: Path, files: List[str]) -> None:
    dst.mkdir(parents=True, exist_ok=True)
    for name in files:
        s = src / name
        if s.exists():
            shutil.copy2(s, dst / name)
    print(f"[lc] installed mod -> {dst}")


def install_probe(game_dir: Path) -> None:
    install_mod_tree(PROBE_SRC, game_dir / "mods" / "plugin_lc_probe", ["modinfo.lua", "modmain.lua"])


def install_stress_bot(game_dir: Path) -> None:
    install_mod_tree(STRESS_SRC, game_dir / "mods" / "stress_test_bot", ["modinfo.lua", "modmain.lua"])


class LogProcess:
    def __init__(self, name: str):
        self.name = name
        self.proc: Optional[subprocess.Popen] = None
        self.lines: List[str] = []
        self.tokens: Set[str] = set()
        self.token_bodies: dict[str, str] = {}
        # Multi-value tokens (e.g. LG_CLIENT_CONFIG key=value samples)
        self.token_values: dict[str, List[str]] = {}
        self.fatal = False
        self._thread: Optional[threading.Thread] = None
        self.started_at: Optional[float] = None
        self.observations: list[tuple[float, str]] = []
        self._observation_lock = threading.Lock()
        self.on_observe: Optional[Callable] = None
        self.observation_error: Optional[str] = None

    def observe(self, line: str) -> None:
        observed_at = time.perf_counter()
        if self.on_observe:
            try:
                self.on_observe(self, observed_at, line)
            except Exception as exc:
                self.observation_error = f"{type(exc).__name__}: {exc}"
                self.fatal = True
        # Publish readiness only after its clocks/markers have been recorded.
        with self._observation_lock:
            self.observations.append((observed_at, line))
            self.lines.append(line)

    def elapsed_until(self, marker: str) -> Optional[float]:
        if self.started_at is None:
            return None
        with self._observation_lock:
            for observed_at, line in self.observations:
                if marker in line:
                    return observed_at - self.started_at
        return None

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def _read(self) -> None:
        assert self.proc and self.proc.stdout
        reader = io.TextIOWrapper(self.proc.stdout, encoding="utf-8", errors="replace")
        for line in reader:
            line = line.rstrip("\n\r")
            self.observe(line)
            safe_print(f"[{self.name}] {line}")
            if TOKEN_PREFIX in line:
                try:
                    part = line.split(TOKEN_PREFIX, 1)[1]
                    bits = part.split(None, 1)
                    tok = bits[0]
                    # DST client logs often append a trailing tab.
                    body = (bits[1] if len(bits) > 1 else "").strip()
                    self.token_bodies[tok] = body
                    self.token_values.setdefault(tok, []).append(body)
                    self.tokens.add(tok)
                    print(f"[lc] log-token {tok} {body}".rstrip())
                except Exception:
                    pass
            for tok, needles in INJECT_LOG_MARKERS:
                if tok not in self.tokens and all(n in line for n in needles):
                    self.tokens.add(tok)
                    self.token_bodies.setdefault(tok, "injector log")
                    print(f"[lc] log-token {tok} (injector log marker)")
            for pat in FATAL_PATTERNS:
                if pat.lower() in line.lower():
                    self.fatal = True

    def stop(self, graceful_lua: Optional[str] = None,
             timeout: Optional[float] = None) -> int:
        if not self.proc:
            return 0
        if self.alive():
            if graceful_lua and self.proc.stdin:
                try:
                    self.proc.stdin.write((graceful_lua.strip() + "\n").encode("utf-8"))
                    self.proc.stdin.flush()
                except Exception:
                    pass
            try:
                self.proc.wait(timeout=min(15, T_SHUTDOWN)
                               if timeout is None else timeout)
            except subprocess.TimeoutExpired:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=5)
        code = self.proc.returncode if self.proc.returncode is not None else -1
        if self._thread:
            self._thread.join(timeout=2)
        print(f"[lc] {self.name} exit code={code}")
        return code


def start_dedicated(
    game_dir: Path, cluster: str, persist_root: Path, extra_env: Optional[dict] = None,
    on_observe: Optional[Callable] = None,
) -> LogProcess:
    exe = find_server_exe(game_dir)
    assert exe is not None
    lp = LogProcess("dedicated")
    lp.on_observe = on_observe
    cmd = [
        str(exe),
        "-offline",
        "-persistent_storage_root",
        str(persist_root),
        "-conf_dir",
        "DoNotStarveTogether",
        "-cluster",
        cluster,
        "-shard",
        "Master",
        "-backup_log_count",
        "3",
        "-backup_log_period",
        "0",
        "-sigprefix",
        "DST_Master",
    ]
    env = os.environ.copy()
    # The client uses the dev branch patch. Match it on the server so the
    # direct connection's native version check sees the same branch (Windows).
    inject_env = build_inject_env(game_dir, extra={"AppVersionDevPatch": "1"})
    if extra_env:
        inject_env.update(extra_env)
    env.update({k: str(v) for k, v in inject_env.items()})
    print(f"[lc] dedicated: {' '.join(cmd)}")
    if inject_env:
        print(f"[lc] dedicated inject env: {sorted(inject_env.keys())}")
    lp.started_at = time.perf_counter()
    lp.proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        cwd=str(game_dir / "bin64"),
        env=env,
        text=False,
    )
    lp._thread = threading.Thread(target=lp._read, daemon=True)
    lp._thread.start()
    return lp


def wait_dedicated_ready(ded: LogProcess, timeout: float) -> bool:
    # LAN broadcasting starts before worldgen; wait for the world/session so
    # the bot's finite discovery window is not spent waiting for worldgen.
    marker = "Telling Client our new session identifier"
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not ded.alive():
            eprint("[lc] dedicated died before ready")
            return False
        if any(marker in line for line in ded.lines):
            print(f"[lc] dedicated ready marker: {marker}")
            return True
        time.sleep(0.5)
    eprint("[lc] dedicated ready timeout")
    return False


def start_client(
    game_dir: Path, force_mods: str, extra_env: Optional[dict] = None,
    persist_root: Optional[Path] = None,
    on_observe: Optional[Callable] = None,
) -> LogProcess:
    exe = find_client_exe(game_dir)
    assert exe is not None
    ensure_steam_appid(game_dir)
    lp = LogProcess("client")
    lp.on_observe = on_observe
    # The bot connects after the front end has entered offline mode.
    cmd = [
        str(exe),
        "-debug_random_data",
        "-offline",
        f"-force_enable_mods={force_mods}",
    ]
    if persist_root is not None:
        cmd.extend(["-persistent_storage_root", str(persist_root)])
    env = os.environ.copy()
    env["AppVersionDevPatch"] = "1"
    inject_env = build_inject_env(game_dir, extra=extra_env)
    env.update({k: str(v) for k, v in inject_env.items()})
    print(f"[lc] client: {' '.join(cmd)}")
    print(f"[lc] client inject env: {sorted(inject_env.keys())}")
    lp.started_at = time.perf_counter()
    lp.proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        cwd=str(game_dir / "bin64"),
        env=env,
        text=False,
    )
    lp._thread = threading.Thread(target=lp._read, daemon=True)
    lp._thread.start()
    return lp


def start_client_host(game_dir: Path) -> LogProcess:
    force_mods = "plugin_lc_probe"  # no stress_test_bot
    extra = {
        "LC_HOST_MODE": "1",
        "LC_HOST_SLOT": os.environ.get("LC_HOST_SLOT", "1"),
        "AppVersionDevPatch": "1",
    }
    # Optional destructive empty-slot worldgen (probe reads these).
    if os.environ.get("LC_HOST_FORCE_EMPTY"):
        extra["LC_HOST_FORCE_EMPTY"] = os.environ["LC_HOST_FORCE_EMPTY"]
    return start_client(game_dir, force_mods, extra_env=extra)


def wait_tokens(client: LogProcess, names: tuple[str, ...], timeout: float) -> bool:
    pending = set(names)
    deadline = time.time() + timeout
    while time.time() < deadline:
        if client.fatal:
            eprint("[lc] fatal pattern on client")
            return False
        if not client.alive():
            eprint(f"[lc] client died; pending={pending}")
            return False
        for n in list(pending):
            if n in client.tokens:
                print(f"[lc] got {n}")
                pending.discard(n)
        if not pending:
            return True
        time.sleep(0.5)
    eprint(f"[lc] timeout waiting tokens: {pending}")
    return False


def verify_profile_tokens(client: LogProcess, profile_name: str) -> bool:
    """Phase-2: assert LG_CLIENT_CONFIG samples match profile overrides."""
    sys.path.insert(0, str(SELF))
    from mod_config import load_profile

    expected = load_profile(profile_name)
    if not expected:
        print(f"[lc] profile {profile_name} is empty (defaults) — skip config assert")
        return True

    samples = client.token_values.get("LG_CLIENT_CONFIG", [])
    got: dict[str, str] = {}
    for body in samples:
        if "=" not in body:
            continue
        k, v = body.split("=", 1)
        got[k] = v

    if not got:
        eprint("[lc] no LG_CLIENT_CONFIG tokens — cannot verify profile")
        return False

    ok = True
    for k, exp in expected.items():
        if k not in got:
            # profile may set keys probe does not sample; skip unknown
            continue
        actual = got[k]
        exp_s = str(exp).lower() if isinstance(exp, bool) else str(exp)
        act_s = actual.lower() if actual in ("true", "false", "True", "False") else actual
        if isinstance(exp, bool):
            act_s = actual.lower()
            exp_s = "true" if exp else "false"
        if act_s != exp_s:
            eprint(f"[lc] config mismatch {k}: expected={exp_s!r} got={actual!r}")
            ok = False
        else:
            print(f"[lc] config ok {k}={actual}")
    return ok


def report_timings(
    mode: str,
    started_at: float,
    ready_at: Optional[float],
    success: bool,
    server: Optional[LogProcess],
    client: Optional[LogProcess],
    output: Optional[Path],
) -> None:
    record = {
        "schema_version": 1,
        "mode": mode,
        "success": success,
        "server_launch_to_world_seconds": (
            server.elapsed_until("Telling Client our new session identifier") if server else None
        ),
        "client_launch_to_inject_seconds": (
            client.elapsed_until("LG_CLIENT_INJECT_OK") if client else None
        ),
        "client_launch_to_world_seconds": (
            client.elapsed_until("LG_CLIENT_WORLD_READY") if client else None
        ),
        "workflow_to_ready_seconds": ready_at - started_at if ready_at is not None else None,
        "test_total_seconds": time.perf_counter() - started_at,
        "hold_seconds": T_HOLD,
    }
    print("[lc] TIMINGS " + json.dumps(record, sort_keys=True))
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")


def run_p1b(
    game_dir: Path, cluster: str, profile: Optional[str] = None,
    timings_json: Optional[Path] = None,
) -> int:
    if not ensure_injector(game_dir):
        return 1
    if not find_server_exe(game_dir):
        eprint("[lc] dedicated server binary missing")
        return 1
    if not find_client_exe(game_dir):
        eprint("[lc] client binary missing")
        return 1

    install_probe(game_dir)
    install_stress_bot(game_dir)

    # Native Injector splits force_enable_mods on ';' (GameLua.cpp), not commas.
    force_mods = "plugin_lc_probe;stress_test_bot"

    # Match the server harness: an absolute, isolated offline cluster needs
    # neither an existing user save nor a cluster_token.
    persist_root = Path(tempfile.mkdtemp(prefix="ds_lc_smoke_"))
    ded: Optional[LogProcess] = None
    client: Optional[LogProcess] = None
    started_at = time.perf_counter()
    ready_at: Optional[float] = None
    success = False
    try:
        server_port = free_udp_port(10999)
        write_offline_cluster(persist_root, cluster, "Master", server_port=server_port)
        print(f"[lc] persist root: {persist_root} (server_port={server_port})")
        ded = start_dedicated(game_dir, cluster, persist_root)
        if not wait_dedicated_ready(ded, T_DEDICATED_READY):
            return 1

        client = start_client(
            game_dir,
            force_mods,
            extra_env={
                "STRESS_LAN_OFFLINE": "1",
                "STRESS_CONNECT_IP": "127.0.0.1",
                "STRESS_CONNECT_PORT": str(server_port),
            },
        )

        if not wait_tokens(
            client,
            ("LG_CLIENT_MOD_LOADED", "LG_CLIENT_INJECT_OK", "LG_CLIENT_PLUGINS_OK"),
            T_INJECT,
        ):
            if "LG_CLIENT_INJECT_SCRUBBED" in client.tokens:
                eprint("[lc] injector tables scrubbed (expected); no injector log marker")
            return 1

        if profile:
            # Config samples are emitted in same AddGamePostInit as inject tokens.
            if not verify_profile_tokens(client, profile):
                return 1

        if not wait_tokens(client, ("LG_CLIENT_WORLD_READY",), T_WORLD):
            return 1
        ready_at = client.started_at + client.elapsed_until("LG_CLIENT_WORLD_READY")

        print(f"[lc] holding stable for {T_HOLD}s...")
        hold_end = time.time() + T_HOLD
        while time.time() < hold_end:
            if not client.alive() or client.fatal:
                eprint("[lc] lost stability during hold")
                return 1
            if not ded.alive():
                eprint("[lc] dedicated died during hold")
                return 1
            time.sleep(0.5)

        print("[lc] LG_CLIENT_STABLE (orchestrator)")
        print("[lc] PASS client inject smoke (P1b)")
        success = True
        return 0
    finally:
        if client is not None:
            client.stop()
        if ded is not None:
            ded.stop(graceful_lua="c_shutdown(true)")
        remove_persist_tree(persist_root)
        report_timings("p1b", started_at, ready_at, success, ded, client, timings_json)


def run_p1_host(
    game_dir: Path, profile: Optional[str] = None, timings_json: Optional[Path] = None
) -> int:
    if not ensure_injector(game_dir):
        return 1
    if not find_client_exe(game_dir):
        eprint("[lc] client binary missing")
        return 1

    install_probe(game_dir)
    # Do NOT install/enable stress_test_bot

    started_at = time.perf_counter()
    ready_at: Optional[float] = None
    success = False
    client = start_client_host(game_dir)
    try:
        if not wait_tokens(
            client,
            ("LG_CLIENT_MOD_LOADED", "LG_CLIENT_INJECT_OK", "LG_CLIENT_PLUGINS_OK"),
            T_INJECT,
        ):
            if "LG_CLIENT_INJECT_SCRUBBED" in client.tokens:
                eprint("[lc] injector tables scrubbed (expected); no injector log marker")
            return 1

        if profile and not verify_profile_tokens(client, profile):
            return 1

        # Host may emit HOST_STARTED before world; require HOST_OK or fail after T_HOST+T_WORLD window
        if not wait_tokens(client, ("LG_CLIENT_WORLD_READY",), T_WORLD):
            if "LG_CLIENT_HOST_FAIL" in client.tokens:
                eprint(f"[lc] host fail: {client.token_bodies.get('LG_CLIENT_HOST_FAIL')}")
            return 1
        ready_at = client.started_at + client.elapsed_until("LG_CLIENT_WORLD_READY")

        if "LG_CLIENT_HOST_OK" not in client.tokens:
            # allow late emit shortly after world
            if not wait_tokens(client, ("LG_CLIENT_HOST_OK",), min(T_HOST, 60)):
                if "LG_CLIENT_HOST_FAIL" in client.tokens:
                    eprint(f"[lc] host fail: {client.token_bodies.get('LG_CLIENT_HOST_FAIL')}")
                else:
                    eprint("[lc] missing LG_CLIENT_HOST_OK")
                return 1

        print(f"[lc] holding stable for {T_HOLD}s...")
        hold_end = time.time() + T_HOLD
        while time.time() < hold_end:
            if not client.alive() or client.fatal:
                eprint("[lc] lost stability during hold")
                return 1
            time.sleep(0.5)

        print("[lc] LG_CLIENT_STABLE (orchestrator)")
        print("[lc] PASS client inject smoke (host)")
        success = True
        return 0
    finally:
        client.stop()
        report_timings("host", started_at, ready_at, success, None, client, timings_json)

def main() -> int:
    parser = argparse.ArgumentParser(description="L-C client inject smoke")
    parser.add_argument("--cluster", default=os.environ.get("LC_CLUSTER", "LGPluginTest"))
    parser.add_argument("--game-dir", default=None)
    parser.add_argument(
        "--mode",
        choices=("p1b", "host", "offline"),
        default=os.environ.get("LC_MODE", "p1b"),
        help="p1b=dedicated+loopback; host=client-host single process; offline=alias of host",
    )
    parser.add_argument(
        "--profile",
        default=os.environ.get("LC_PROFILE"),
        help="Phase-2: apply tests/plugin_client/profiles/<name>.json before launch",
    )
    parser.add_argument(
        "--timings-json", type=Path,
        default=os.environ.get("LC_TIMINGS_JSON"),
        help="Write startup milestones and total test time as JSON",
    )
    args = parser.parse_args()

    game_dir = Path(args.game_dir) if args.game_dir else resolve_game_dir()
    if not game_dir or not find_client_exe(game_dir):
        print("[lc] SKIP: DST client binary not found")
        print("[lc] set DST_GAME_DIR to enable L-C")
        return 2

    print(f"[lc] game_dir={game_dir}")
    print(f"[lc] mode={args.mode}")

    if args.profile:
        # Local import so dry SKIP path does not require config file present.
        sys.path.insert(0, str(SELF))
        from mod_config import apply_profile, load_saved_options, resolve_config_path

        cfg_path = resolve_config_path()
        print(f"[lc] applying profile={args.profile} -> {cfg_path}")
        apply_profile(args.profile)
        print(f"[lc] saved options sample: {load_saved_options(cfg_path)}")

    mode = args.mode
    if mode == "offline":
        mode = "host"
    if mode == "host":
        return run_p1_host(game_dir, profile=args.profile, timings_json=args.timings_json)
    return run_p1b(game_dir, args.cluster, profile=args.profile, timings_json=args.timings_json)


if __name__ == "__main__":
    code = main()
    if code == 2:
        if os.environ.get("LG_REQUIRE_GAME") == "1" or os.environ.get("LC_REQUIRE_GAME") == "1":
            sys.exit(1)
        print("[lc] ctest: skip mapped to exit 0 (set LG_REQUIRE_GAME=1 or LC_REQUIRE_GAME=1 to require game)")
        sys.exit(0)
    sys.exit(code)
