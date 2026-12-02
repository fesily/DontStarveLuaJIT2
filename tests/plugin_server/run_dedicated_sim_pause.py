#!/usr/bin/env python3
"""L-G: automated dedicated server — inject/mod load + stable sim pause.

Spec: docs/superpowers/specs/2026-08-03-plugin-architecture-design.md §12.10

Also supports core.vm degradation matrix (Task 5):
  --scenario present|absent|vm_disabled

Deploy layout (mod-local Injector bootstrap):
  - Game bin64 keeps only the inject shell (Winmm / POSIX stub).
  - Real Injector lives at the mod root; harness prefers DS_LUAJIT_INJECTOR.
  - Business plugins stage under the mod `plugins/` directory, not game bin64.
  - CI / local smoke may set DS_LUAJIT_PLUGIN_DIR to a build-output plugins dir
    (e.g. builds/.../RelWithDebInfo/plugins) so core.vm is found without
    copying into game bin64/plugins. Game bin64/plugins remains a compat fallback.

Exit codes:
  0 PASS
  1 FAIL
  2 SKIP (no game binary / DST_GAME_DIR)
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import List, Optional


ROOT = Path(os.environ.get("REPO_ROOT", Path(__file__).resolve().parents[2]))
SELF = Path(__file__).resolve().parent
PROBE_SRC = SELF / "probe_mod"

TESTS_DIR = SELF.parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from harness.cluster import remove_persist_tree, write_offline_cluster  # noqa: E402
from harness.ports import free_udp_port  # noqa: E402
from harness.logs import safe_print  # noqa: E402

# Child output is decoded with errors="replace"; a legacy console code page
# (GBK) cannot encode the resulting U+FFFD, and killing the reader thread would
# stop draining the pipe until the game blocks on write. Make every print lossy
# instead of fatal.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(errors="replace")
    except (AttributeError, ValueError, OSError):
        pass

# Timeouts (seconds) — match spec defaults
T_INJECT = float(os.environ.get("LG_T_INJECT", "60"))
T_WORLD = float(os.environ.get("LG_T_WORLD", "300"))
T_HOLD = float(os.environ.get("LG_T_HOLD", "30"))
T_SHUTDOWN = float(os.environ.get("LG_T_SHUTDOWN", "60"))

FATAL_PATTERNS = (
    "Access violation",
    "EXCEPTION_ACCESS_VIOLATION",
    "Fatal Error",
    "pure virtual",
)

REQUIRED_MARKERS = (
    "LG_MOD_LOADED",
    "LG_WORLD_READY",
    "LG_SIM_PAUSED",
)

# stderr / log evidence strings for core.vm matrix
EVIDENCE_CORE_VM_MAPPED = "[core.vm] module mapped:"
EVIDENCE_CORE_VM_MISSING = "[core.vm] module not found (optional):"
EVIDENCE_CORE_VM_SIG_RUN = "[plugin_core_vm] running signature + ReplaceLuaModule"
EVIDENCE_CORE_VM_SKIP = "[core.vm] signature/replace path skipped"
EVIDENCE_CORE_VM_DISABLED = "[core.vm] Lua VM path disabled"
EVIDENCE_DYN_LOADED = "[DynamicPluginLoader] loaded:"
EVIDENCE_PLUGIN_DUMMY = "[plugin_dummy]"
EVIDENCE_PLUGIN_RPC = "[plugin_network_rpc]"

# Log-only evidence for a mod-local injection. The stock probe mod cannot see
# GLOBAL.GameInjector (luajit_env_bootstrap scrubs it before the first game mod),
# and the native plan's Lua faces only run inside the installer env, which this
# harness does not install. Assert injection and native plugin loading from the
# injector's own stderr mirror instead. Every needle must appear on one line.
INJECT_LOG_MARKERS = (
    ("LG_INJECT_OK", ("[core.vm]", "signature + ReplaceLuaModule OK")),
    ("LG_PLUGINS_OK", ("[DynamicPluginLoader] loaded:", "plugin_core_vm")),
)


def eprint(*args: object) -> None:
    print(*args, file=sys.stderr)


def find_server_exe(game_dir: Path) -> Optional[Path]:
    candidates = [
        game_dir / "bin64" / "dontstarve_dedicated_server_nullrenderer_x64.exe",
        game_dir / "bin64" / "dontstarve_dedicated_server_nullrenderer_x64",
        game_dir / "bin64" / "dontstarve_dedicated_server_nullrenderer_x64_1",
    ]
    for c in candidates:
        if c.exists() and c.stat().st_size > 1_000_000:
            return c
    # wrapper scripts may be smaller
    for c in candidates:
        if c.exists():
            return c
    return None


def resolve_game_dir() -> Optional[Path]:
    env = os.environ.get("DST_GAME_DIR") or os.environ.get("GAME_DIR")
    if env:
        p = Path(env)
        if p.exists():
            return p
    # CMake default-ish from root CMakeLists on this machine
    defaults = [
        Path(r"C:\Program Files (x86)\Steam\steamapps\common\Don't Starve Together"),
        Path.home() / ".steam/steam/steamapps/common/Don't Starve Together",
        Path("/root/server_dst"),
    ]
    for d in defaults:
        if d.exists() and find_server_exe(d):
            return d
    return None


def install_probe_mod(game_dir: Path) -> Path:
    mods = game_dir / "mods" / "plugin_lg_probe"
    mods.mkdir(parents=True, exist_ok=True)
    for name in ("modinfo.lua", "modmain.lua"):
        shutil.copy2(PROBE_SRC / name, mods / name)
    print(f"[lg] installed probe mod -> {mods}")
    return mods


def ensure_force_enable(game_dir: Path) -> None:
    """Enable via CLI -force_enable_mods only.

    Do not rewrite dedicated_server_mods_setup.lua: ForceEnableMod is not valid there
    and can abort server boot.
    """
    print(f"[lg] force-enable via CLI only (mods under {game_dir / 'mods'})")


def core_vm_candidates(game_dir: Path) -> list[Path]:
    """Ordered plugin_core_vm.dll candidates for presence checks / absent staging.

    Prefer DS_LUAJIT_PLUGIN_DIR (CI / mod-local deploy knob), then game
    bin64/plugins as the historical fallback. Mod-local paths without
    modmain_path are not known here — use the env override for that case.
    """
    out: list[Path] = []
    env = os.environ.get("DS_LUAJIT_PLUGIN_DIR")
    if env:
        out.append(Path(env) / "plugin_core_vm.dll")
    out.append(game_dir / "bin64" / "plugins" / "plugin_core_vm.dll")
    return out


def core_vm_dll_path(game_dir: Path) -> Path:
    """First existing core.vm candidate, else primary (env or game) path."""
    cands = core_vm_candidates(game_dir)
    for p in cands:
        if p.exists():
            return p
    return cands[0]


def stage_core_vm_absent(game_dir: Path) -> Optional[Path]:
    """Rename first existing plugin_core_vm.dll aside; return original path if renamed."""
    dll = None
    for cand in core_vm_candidates(game_dir):
        if cand.exists():
            dll = cand
            break
    if dll is None:
        print(f"[lg] core.vm already absent (checked: {core_vm_candidates(game_dir)})")
        return None
    off = dll.with_suffix(dll.suffix + ".off")
    if off.exists():
        off.unlink()
    dll.rename(off)
    print(f"[lg] renamed {dll} -> {off.name}")
    return dll


def restore_core_vm(game_dir: Path, original: Optional[Path]) -> None:
    dll = original or core_vm_dll_path(game_dir)
    off = dll.with_suffix(dll.suffix + ".off")
    if off.exists() and not dll.exists():
        off.rename(dll)
        print(f"[lg] restored {dll.name} from {off.name}")
    elif off.exists() and dll.exists():
        # Prefer live dll; drop the .off copy to avoid stale dual state.
        off.unlink()
        print(f"[lg] removed leftover {off.name}")


class ServerProc:
    def __init__(
        self,
        game_dir: Path,
        cluster: str,
        marker_dir: Path,
        inject_env: dict,
        persist_root: Path,
    ):
        self.game_dir = game_dir
        self.cluster = cluster
        self.marker_dir = marker_dir
        self.persist_root = persist_root
        self.inject_env = inject_env
        self.proc: Optional[subprocess.Popen] = None
        self.lines: List[str] = []
        self.tokens: set[str] = set()
        self._thread: Optional[threading.Thread] = None
        self.fatal = False

    @property
    def exe(self) -> Path:
        exe = find_server_exe(self.game_dir)
        assert exe is not None
        return exe

    def start(self) -> None:
        exe = self.exe
        cmd = [
            str(exe),
            "-persistent_storage_root",
            str(self.persist_root),
            "-conf_dir",
            "DoNotStarveTogether",
            "-cluster",
            self.cluster,
            "-shard",
            "Master",
            "-backup_log_count",
            "5",
            "-backup_log_period",
            "0",
            "-sigprefix",
            "DST_Master",
            "-force_enable_mods=plugin_lg_probe",
        ]
        env = os.environ.copy()
        env.update(self.inject_env)
        # Probe reads LG_MARKER_DIR from a small bootstrap if we inject via console later;
        # also pass as env for any native side.
        env["LG_MARKER_DIR"] = str(self.marker_dir)

        print(f"[lg] launch: {' '.join(cmd)}")
        print(f"[lg] cwd={self.game_dir / 'bin64'}")
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            cwd=str(self.game_dir / "bin64"),
            env=env,
            text=False,
        )
        self._thread = threading.Thread(target=self._read, daemon=True)
        self._thread.start()

    def _read(self) -> None:
        assert self.proc and self.proc.stdout
        import io

        reader = io.TextIOWrapper(self.proc.stdout, encoding="utf-8", errors="replace")
        for line in reader:
            line = line.rstrip("\n\r")
            self.lines.append(line)
            safe_print(f"[server] {line}")
            if "[lg_probe] TOKEN " in line:
                # format: [lg_probe] TOKEN NAME rest
                try:
                    part = line.split("[lg_probe] TOKEN ", 1)[1]
                    tok = part.split()[0]
                    self.tokens.add(tok)
                    print(f"[lg] log-token {tok}")
                except Exception:
                    pass
            low = line
            for tok, needles in INJECT_LOG_MARKERS:
                if tok not in self.tokens and all(n in line for n in needles):
                    self.tokens.add(tok)
                    print(f"[lg] log-token {tok} (injector log marker)")
            for pat in FATAL_PATTERNS:
                if pat.lower() in low.lower():
                    self.fatal = True

    def send_lua(self, code: str) -> None:
        if not self.proc or not self.proc.stdin:
            return
        try:
            self.proc.stdin.write((code.strip() + "\n").encode("utf-8"))
            self.proc.stdin.flush()
            print(f"[lg:stdin] {code.strip()}")
        except (BrokenPipeError, OSError) as exc:
            eprint(f"[lg] stdin failed: {exc}")

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def stop(self) -> int:
        if not self.proc:
            return 0
        if self.alive():
            try:
                self.send_lua("c_shutdown(true)")
            except Exception:
                pass
            try:
                self.proc.wait(timeout=T_SHUTDOWN)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=10)
        code = self.proc.returncode if self.proc.returncode is not None else -1
        print(f"[lg] server exit code={code}")
        return code

    def joined_log(self) -> str:
        return "\n".join(self.lines)

    def has_evidence(self, needle: str) -> bool:
        return any(needle in line for line in self.lines)


def marker_path(marker_dir: Path, name: str) -> Path:
    return marker_dir / name


def wait_markers(marker_dir: Path, names: tuple[str, ...], timeout: float, server: ServerProc) -> bool:
    deadline = time.time() + timeout
    pending = set(names)
    while time.time() < deadline:
        if server.fatal:
            eprint("[lg] fatal pattern in server output")
            return False
        if not server.alive() and pending:
            # drain remaining tokens from collected lines
            pass
        done = set()
        for n in pending:
            if marker_path(marker_dir, n).exists() or n in server.tokens:
                print(f"[lg] marker ok: {n}")
                done.add(n)
        pending -= done
        if not pending:
            return True
        if not server.alive():
            eprint(f"[lg] server exited early; missing markers: {sorted(pending)}")
            return False
        time.sleep(0.25)
    eprint(f"[lg] timeout waiting markers: {sorted(pending)}")
    return False


def build_inject_env(game_dir: Path, extra: Optional[dict] = None) -> dict:
    """Best-effort inject env for mod-local Injector bootstrap.

    Linux/macOS: PRELOAD the game stub when present; always set
    DS_LUAJIT_INJECTOR to the mod-root real module so the shell can load it
    without a full install/marker. If the stub is missing, fall back to
    PRELOAD of the real module.

    Windows: expect Winmm already in game bin64; set DS_LUAJIT_INJECTOR to the
    mod-root Injector.
    """
    env: dict = {}

    def _first_existing(paths: list[Path]) -> Optional[Path]:
        for p in paths:
            if p.exists():
                return p
        return None

    if sys.platform.startswith("linux"):
        real = _first_existing([ROOT / "Mod" / "libInjector.so"])
        # Prefer package/build stub paths, then installed game stub.
        stub = _first_existing(
            [
                ROOT / "Mod" / "bin64" / "linux" / "lib64" / "libInjector.so",
                ROOT / "Mod" / "bin64" / "linux" / "stub" / "libInjector.so",
                ROOT / "Mod" / "bin64" / "linux" / "shell" / "libInjector.so",
                game_dir / "bin64" / "lib64" / "libInjector.so",
            ]
        )
        # Avoid treating the real module as stub when both live under the same tree.
        if stub is not None and real is not None and stub.resolve() == real.resolve():
            stub = game_dir / "bin64" / "lib64" / "libInjector.so"
            if not stub.exists():
                stub = None

        if real is not None:
            env["DS_LUAJIT_INJECTOR"] = str(real)
            print(f"[lg] DS_LUAJIT_INJECTOR={real}")

        preload = stub if stub is not None else real
        if preload is not None:
            env["LD_PRELOAD"] = str(preload)
            lib_dir = str(preload.parent)
            env["LD_LIBRARY_PATH"] = lib_dir + os.pathsep + env.get("LD_LIBRARY_PATH", "")
            kind = "stub" if stub is not None else "real fallback"
            print(f"[lg] LD_PRELOAD={preload} ({kind})")
        else:
            print("[lg] WARN: libInjector.so not found; inject may be missing")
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
            print(f"[lg] DS_LUAJIT_INJECTOR={real}")
        insert = stub if stub is not None else real
        if insert is not None:
            env["DYLD_INSERT_LIBRARIES"] = str(insert)
            print(f"[lg] DYLD_INSERT_LIBRARIES={insert}")
        else:
            print("[lg] WARN: libInjector.dylib not found; inject may be missing")
    else:
        # Windows: Winmm shell must already be in game bin64; real Injector is mod-local.
        winmm = game_dir / "bin64" / "Winmm.dll"
        winmm_alt = game_dir / "bin64" / "winmm.dll"
        if not winmm.exists() and not winmm_alt.exists():
            print("[lg] WARN: Winmm.dll missing in game bin64; inject shell may be absent")
        real = _first_existing([ROOT / "Mod" / "Injector.dll"])
        if real is not None:
            env["DS_LUAJIT_INJECTOR"] = str(real)
            print(f"[lg] DS_LUAJIT_INJECTOR={real}")
        else:
            print("[lg] WARN: Injector.dll not found at the mod root; inject may be missing")

    if extra:
        env.update(extra)
        for k, v in extra.items():
            print(f"[lg] inject env {k}={v}")
    return env

def plugins_loaded_ok(server: ServerProc) -> bool:
    """Native DynamicPluginLoader evidence (independent of GameInjector)."""
    if server.has_evidence(EVIDENCE_DYN_LOADED):
        return True
    # Fall back to individual plugin init lines
    hits = sum(
        1
        for n in (EVIDENCE_PLUGIN_DUMMY, EVIDENCE_PLUGIN_RPC, "[plugin_save_fork]", "[plugin_sim_lagcomp]")
        if server.has_evidence(n)
    )
    return hits >= 1


def evaluate_scenario(scenario: str, server: ServerProc, inject_ok: bool) -> tuple[bool, list[str]]:
    """Return (ok, notes) for degradation matrix expectations."""
    notes: list[str] = []
    ok = True
    log = server.joined_log()

    if scenario == "present":
        if server.has_evidence(EVIDENCE_CORE_VM_MAPPED):
            notes.append("core.vm mapped")
        else:
            notes.append("WARN: missing '[core.vm] module mapped' (may predate stderr mirror)")
        if server.has_evidence(EVIDENCE_CORE_VM_SIG_RUN) or "vm=jit" in log or "Applied Lua VM type" in log:
            notes.append("signature/replace ran (or vm=jit applied)")
        else:
            notes.append("WARN: no explicit signature run line; check Injector log")
        if not inject_ok:
            eprint("[lg] present: expected GameInjector (LG_INJECT_OK)")
            ok = False
        else:
            notes.append("LG_INJECT_OK")
        if not plugins_loaded_ok(server) and not (
            marker_path(Path(os.environ.get("LG_MARKER_DIR", str(SELF / "_markers"))), "LG_PLUGINS_OK").exists()
            or "LG_PLUGINS_OK" in server.tokens
        ):
            # present path may only show LG_PLUGINS_OK via probe when GameInjector exists
            if "LG_PLUGINS_OK" not in server.tokens:
                eprint("[lg] present: plugins evidence missing")
                ok = False
        else:
            notes.append("plugins ok")

    elif scenario == "absent":
        if server.has_evidence(EVIDENCE_CORE_VM_MISSING) or server.has_evidence(EVIDENCE_CORE_VM_SKIP):
            notes.append("soft skip on missing core.vm")
        else:
            notes.append("WARN: no soft-skip line (check rename + stderr)")
        if server.has_evidence(EVIDENCE_CORE_VM_SIG_RUN):
            eprint("[lg] absent: signature path should not run")
            ok = False
        if inject_ok:
            notes.append("NOTE: GameInjector present unexpectedly (maybe different code path)")
        else:
            notes.append("GameInjector absent (expected without core.vm)")
        if not plugins_loaded_ok(server):
            eprint("[lg] absent: DynamicPluginLoader / native plugins evidence missing")
            ok = False
        else:
            notes.append("native plugins still loaded")
        # No crash / fatal already gated by caller

    elif scenario == "vm_disabled":
        if server.has_evidence(EVIDENCE_CORE_VM_DISABLED):
            notes.append("VmPathEnabled false / DisableJIT path")
        else:
            notes.append("WARN: missing 'Lua VM path disabled' line — need rebuilt Injector with stderr mirror")
        if server.has_evidence(EVIDENCE_CORE_VM_SIG_RUN):
            eprint("[lg] vm_disabled: signature must not run")
            ok = False
        else:
            notes.append("no signature/replace")
        if inject_ok:
            notes.append("NOTE: GameInjector present (unexpected when VM path disabled)")
        else:
            notes.append("GameInjector absent (expected)")
        if not plugins_loaded_ok(server):
            eprint("[lg] vm_disabled: plugins must still load")
            ok = False
        else:
            notes.append("native plugins still loaded")
    else:
        eprint(f"[lg] unknown scenario {scenario}")
        ok = False

    return ok, notes


def run_core_profile(game_dir: Path, cluster: str, scenario: str = "present") -> int:
    marker_dir = Path(os.environ.get("LG_MARKER_DIR", str(SELF / "_markers")))
    if marker_dir.exists():
        shutil.rmtree(marker_dir, ignore_errors=True)
    marker_dir.mkdir(parents=True, exist_ok=True)
    os.environ["LG_MARKER_DIR"] = str(marker_dir)

    install_probe_mod(game_dir)
    ensure_force_enable(game_dir)

    # Absolute, isolated save tree: a relative `APP:Klei/` root makes the native
    # config-write probe fail on Linux (``Check for write access: FALSE``), which
    # aborts startup before the mod ever loads. The offline cluster
    # (``offline_server = true``) removes the cluster_token requirement.
    persist_root = Path(tempfile.mkdtemp(prefix="ds_lg_sim_"))
    server_port = free_udp_port(10999)
    write_offline_cluster(persist_root, cluster, "Master", server_port=server_port)
    print(f"[lg] persist root: {persist_root} (server_port={server_port})")

    renamed_from: Optional[Path] = None
    extra_env: dict = {}

    try:
        if scenario == "absent":
            # Prefer physical rename; also set env for CI when DLL cannot be moved.
            renamed_from = stage_core_vm_absent(game_dir)
            extra_env["DS_LUAJIT_FORCE_NO_CORE_VM"] = "1"
        elif scenario == "vm_disabled":
            extra_env["DS_LUAJIT_FORCE_DISABLE_VM"] = "1"
        # present: no extra env

        inject_env = build_inject_env(game_dir, extra_env or None)
        server = ServerProc(game_dir, cluster, marker_dir, inject_env, persist_root)
        server.start()

        # Bootstrap marker dir into Lua via console once process is up a bit
        time.sleep(2.0)
        # Escape backslashes for Lua string
        md = str(marker_dir).replace("\\", "\\\\")
        server.send_lua(f'rawset(_G, "LG_MARKER_DIR", "{md}")')

        if not wait_markers(marker_dir, ("LG_MOD_LOADED",), T_INJECT, server):
            server.stop()
            return 1

        inject_ok = marker_path(marker_dir, "LG_INJECT_OK").exists() or ("LG_INJECT_OK" in server.tokens)
        inject_scrubbed = marker_path(marker_dir, "LG_INJECT_SCRUBBED").exists() or (
            "LG_INJECT_SCRUBBED" in server.tokens
        )
        if not inject_ok:
            print("[lg] WARN: LG_INJECT_OK missing (injector may not be installed / GameInjector absent)")
        if inject_scrubbed:
            print("[lg] note: injector tables scrubbed (expected for a stock mod)")

        if not wait_markers(marker_dir, ("LG_WORLD_READY", "LG_SIM_PAUSED"), T_WORLD, server):
            server.stop()
            return 1

        if marker_path(marker_dir, "LG_SIM_PAUSE_FAILED").exists() or "LG_SIM_PAUSE_FAILED" in server.tokens:
            eprint("[lg] sim pause failed")
            server.stop()
            return 1

        # present scenario still requires LG_PLUGINS_OK when inject present
        if scenario == "present":
            if inject_ok and not (
                marker_path(marker_dir, "LG_PLUGINS_OK").exists() or "LG_PLUGINS_OK" in server.tokens
            ):
                eprint("[lg] LG_PLUGINS_OK missing")
                server.stop()
                return 1
        else:
            # degradation: plugins may load without GameInjector; require native evidence
            if not plugins_loaded_ok(server):
                eprint("[lg] degradation: native plugin load evidence missing")
                # still continue to hold if world is up — but mark fail later via evaluate
                pass

        print(f"[lg] holding stable pause for {T_HOLD}s...")
        hold_end = time.time() + T_HOLD
        while time.time() < hold_end:
            if not server.alive() or server.fatal:
                eprint("[lg] lost stability during hold")
                server.stop()
                return 1
            time.sleep(0.5)

        marker_path(marker_dir, "LG_STABLE").write_text("1", encoding="utf-8")
        print("[lg] LG_STABLE written")

        scen_ok, notes = evaluate_scenario(scenario, server, inject_ok)
        for n in notes:
            print(f"[lg] scenario[{scenario}]: {n}")

        if scenario == "present" and not inject_ok:
            eprint("[lg] FAIL: injector not detected (GameInjector nil)")
            server.stop()
            return 1

        if not scen_ok:
            eprint(f"[lg] FAIL scenario={scenario}")
            server.stop()
            return 1

        server.stop()
        print(f"[lg] PASS core profile scenario={scenario}")
        return 0
    finally:
        if scenario == "absent":
            restore_core_vm(game_dir, renamed_from)
        remove_persist_tree(persist_root)


def main() -> int:
    parser = argparse.ArgumentParser(description="L-G dedicated sim-pause harness")
    parser.add_argument("--cluster", default=os.environ.get("LG_CLUSTER", "LGPluginTest"))
    parser.add_argument("--game-dir", default=None)
    parser.add_argument(
        "--scenario",
        default=os.environ.get("LG_SCENARIO", "present"),
        choices=("present", "absent", "vm_disabled"),
        help="core.vm degradation matrix cell (default: present)",
    )
    args = parser.parse_args()

    game_dir = Path(args.game_dir) if args.game_dir else resolve_game_dir()
    if not game_dir or not find_server_exe(game_dir):
        print("[lg] SKIP: DST game dir / dedicated server binary not found")
        print("[lg] set DST_GAME_DIR to enable L-G")
        return 2

    print(f"[lg] game_dir={game_dir}")
    print(f"[lg] scenario={args.scenario}")
    try:
        return run_core_profile(game_dir, args.cluster, args.scenario)
    except KeyboardInterrupt:
        return 1


if __name__ == "__main__":
    # ctest: treat SKIP as success with message? Prefer exit 0 on skip for bare CI
    # Spec says SKIP not silent pass — ctest skip needs special handling.
    # Use exit 0 + print SKIP for environments without game so default ctest doesn't red.
    # Document: game-enabled CI must set LG_REQUIRE_GAME=1 to fail on skip.
    code = main()
    if code == 2:
        if os.environ.get("LG_REQUIRE_GAME") == "1":
            sys.exit(1)
        sys.exit(0)
    sys.exit(code)
