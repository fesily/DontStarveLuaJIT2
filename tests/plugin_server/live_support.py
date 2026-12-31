#!/usr/bin/env python3
"""Shared helpers for live Linux plugin acceptance tests.

Everything is derived from explicit paths (arguments or an already-isolated
environment) so the suite can run in a private game tree without depending on
any developer machine path.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Iterable

from harness.logs import LogWatcher, safe_print, tail
from isolation import (
    _raw_abs_no_symlinks,
    safe_write_text,
)

DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
NATIVE_MODULE_IDS = (
    "debug.dummy",
    "debug.profiler",
    "save.fork",
    "sdk.core_vm",
    "sdk.network_stats",
    "sdk.physics_jolt",
    "core.vm",
    "network.stats",
    "physics.jolt",
)
ANONYMOUS_MODULE_FILES = (
    "plugins/plugin_core_vm/plugin_core_vm.so",
    "plugins/plugin_core_vm/sdk_core_vm.so",
    "plugins/plugin_network_stats/plugin_network_stats.so",
    "plugins/plugin_network_stats/sdk_network_stats.so",
    "plugins/plugin_physics_jolt/plugin_physics_jolt.so",
    "plugins/plugin_physics_jolt/sdk_physics_jolt.so",
    "plugins/plugin_debug_profiler/plugin_debug_profiler.so",
    "plugins/plugin_dummy/plugin_dummy.so",
    "plugins/plugin_save_fork/plugin_save_fork.so",
)
JOLT_FILE_LIBS = (
    "plugins/plugin_physics_jolt/libdj_backend.so",
    "plugins/plugin_physics_jolt/libJolt.so",
)
LUAJIT_VM_LINE = re.compile(
    r"\[luajit\]\tcurrent vm type: \tjit\ttarget vm type: \tjit"
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def is_within(path: Path | str, base: Path | str) -> bool:
    p = os.path.realpath(str(path))
    b = os.path.realpath(str(base))
    return p == b or p.startswith(b + os.sep)


def ensure_real_dir(path: Path) -> None:
    checked = _raw_abs_no_symlinks(path, "directory")
    if checked.exists():
        if checked.is_symlink() or not checked.is_dir():
            raise RuntimeError(f"directory unavailable or symlink: {checked}")
        return
    parent = checked.parent
    if not parent.exists():
        parent.mkdir(parents=True, exist_ok=True)
    checked.mkdir()
    if checked.is_symlink() or not checked.is_dir():
        raise RuntimeError(f"directory unavailable after create: {checked}")


def build_env(
    *,
    game_dir: Path,
    dist: Path,
    scenario_root: Path,
    home: Path,
    tmp: Path,
    extra: dict[str, str] | None = None,
    preload: bool = True,
    log_level: str | None = "info",
) -> dict[str, str]:
    for d in (
        scenario_root,
        home,
        home / ".config",
        home / ".local" / "share",
        home / ".cache",
        tmp,
    ):
        ensure_real_dir(d)
    env = {
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_DATA_HOME": str(home / ".local" / "share"),
        "XDG_CACHE_HOME": str(home / ".cache"),
        "TMPDIR": str(tmp),
        "GAME_DIR": str(game_dir),
        "DST_GAME_DIR": str(game_dir),
        "KLEI_ROOT": str(scenario_root),
        "DS_LUAJIT_INJECTOR": str(dist / "libInjector.so"),
        "DS_LUAJIT_INJECTOR_DIR": str(dist),
        "DS_LUAJIT_PLUGIN_DIR": str(dist / "plugins"),
        "PATH": DEFAULT_PATH,
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TERM": "dumb",
    }
    if preload:
        env["LD_PRELOAD"] = str(dist / "bin64" / "linux" / "lib64" / "libInjector.so")
        env["LD_LIBRARY_PATH"] = os.pathsep.join(map(str, (dist / "deps", dist)))
    if log_level:
        env["log_level"] = log_level
    if extra:
        env.update({str(k): str(v) for k, v in extra.items()})
    return env


def write_launch_plan(
    path: Path,
    *,
    scenario: str,
    exe: Path,
    cwd: Path,
    argv: list[str],
    env: dict[str, str],
    staged_dist: Path,
    game_dir: Path,
    evidence_root: Path,
    state_root: Path | None = None,
    role: str = "server",
    gdb: dict | None = None,
) -> Path:
    if role not in ("server", "server_gdb_diag"):
        raise ValueError(
            f"only private server/server_gdb_diag launch plans are supported: {role!r}")
    if role == "server_gdb_diag" and not isinstance(gdb, dict):
        raise ValueError("server_gdb_diag plan requires gdb object")
    if role == "server" and gdb is not None:
        raise ValueError("server plan must not carry gdb object")
    private_roots = {
        "game": str(game_dir),
        "evidence": str(evidence_root),
    }
    if state_root is not None:
        private_roots["state"] = str(state_root)
    plan = {
        "scenario": scenario,
        "role": role,
        "private_roots": private_roots,
        "exe": str(exe),
        "cwd": str(cwd),
        "staged_dist": str(staged_dist),
        "argv": argv,
        "env": env,
    }
    if gdb is not None:
        plan["gdb"] = gdb
    return safe_write_text(
        path, evidence_root, "evidence", json.dumps(plan, indent=2) + "\n",
        "launch plan",
    )


def run_preflight(
    plan_path: Path,
    log_path: Path,
    evidence_root: Path,
    protected_snapshot: Path,
) -> str:
    gate = Path(__file__).resolve().parent / "preflight_isolation_check.py"
    if not gate.is_file():
        raise RuntimeError(f"repository preflight gate missing: {gate}")
    r = subprocess.run(
        [sys.executable, "-B", str(gate),
         "--launch-plan", str(plan_path),
         "--protected-snapshot", str(protected_snapshot)],
        capture_output=True,
        text=True,
    )
    output = (r.stdout or "") + (r.stderr or "")
    safe_write_text(log_path, evidence_root, "evidence", output, "preflight log")
    if r.returncode != 0:
        raise RuntimeError(
            f"preflight failed rc={r.returncode} for {plan_path}; see {log_path}\n{output}"
        )
    return output


class ServerProcess:
    """A dedicated server child with combined stdout/log-file observation."""

    def __init__(
        self,
        *,
        proc: subprocess.Popen,
        logs: LogWatcher,
        reader,
        pid: int,
        cwd: Path,
    ) -> None:
        self.proc = proc
        self.logs = logs
        self.reader = reader
        self.pid = pid
        self.cwd = cwd

    def alive(self) -> bool:
        return self.proc.poll() is None

    def exit_code(self) -> int | None:
        return self.proc.poll()

    def send_lua(self, code: str) -> None:
        if self.proc.stdin is None:
            return
        try:
            self.proc.stdin.write((code.strip() + "\n").encode("utf-8"))
            self.proc.stdin.flush()
            safe_print(f"[live:stdin] {code.strip()}")
        except (BrokenPipeError, OSError) as exc:
            safe_print(f"[live] stdin failed: {exc}")

    def wait_for(self, pattern: str, timeout: float, *, regex: bool = False) -> bool:
        compiled = re.compile(pattern) if regex else None
        deadline = time.monotonic() + timeout
        while True:
            self.logs.poll_files()
            text = self.logs.joined()
            if (compiled.search(text) if compiled else pattern in text):
                return True
            if not self.alive():
                self.logs.poll_files()
                text = self.logs.joined()
                return bool(compiled.search(text) if compiled else pattern in text)
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.2)

    def capture_maps(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(Path(f"/proc/{self.pid}/maps").read_text(encoding="utf-8"),
                        encoding="utf-8")

    def stop(self, timeout: float = 30.0, *, save: bool = True) -> int:
        if self.alive():
            self.send_lua("c_shutdown(true)" if save else "c_shutdown(false)")
            try:
                self.proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=5)
        if self.proc.stdin is not None:
            try:
                self.proc.stdin.close()
            except OSError:
                pass
        if self.reader is not None:
            self.reader.join(timeout=3)
        self.logs.poll_files()
        return self.proc.returncode if self.proc.returncode is not None else -1

    def write_log(self, path: Path) -> None:
        self.logs.poll_files()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.logs.joined() + "\n", encoding="utf-8")


def launch_server(
    *,
    argv: list[str],
    cwd: Path,
    env: dict[str, str],
) -> ServerProcess:
    # Single log source: merged stdout/stderr. Watching both stdout and
    # server_log duplicated every status line and masked real stalls.
    logs = LogWatcher()
    proc = subprocess.Popen(
        argv,
        cwd=str(cwd),
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=False,
    )
    reader = logs.attach_stdout(proc)
    return ServerProcess(proc=proc, logs=logs, reader=reader, pid=proc.pid, cwd=cwd)


def wait_world_ready(server: ServerProcess, token: str = "LG_WORLD_READY",
                     timeout: float = 240.0) -> bool:
    return server.wait_for(token, timeout)


def map_paths(maps_text: str) -> list[str]:
    paths: list[str] = []
    for line in maps_text.splitlines():
        fields = line.split()
        if len(fields) >= 6:
            path = fields[-1]
            if path.startswith("/"):
                paths.append(path)
    return paths


def check_maps(
    maps_text: str,
    *,
    dist: Path,
    game_dir: Path,
    expect_jolt_file_libs: bool,
    extra_allowed_roots: Iterable[Path] = (),
) -> list[str]:
    """Assert anonymous plugin ELFs, co-located file libs, and dist-contained paths."""
    errors: list[str] = []
    paths = map_paths(maps_text)
    path_set = set(paths)
    dist_str = str(dist)
    game_str = str(game_dir)
    extra_roots = [str(Path(root)) for root in extra_allowed_roots]
    system_prefixes = (
        "/usr/",
        "/lib/",
        "/lib64/",
        "/etc/",
        "/opt/",
        "/snap/",
        "/dev/",
        "/proc/",
        "/sys/",
    )

    def inside(path: str, root: str) -> bool:
        return path == root or path.startswith(root + os.sep)

    for path in paths:
        if not (inside(path, dist_str) or inside(path, game_str)
                or path.startswith(system_prefixes)):
            if not any(inside(path, root) for root in extra_roots):
                errors.append(f"mapped file outside game/dist/system roots: {path}")

    # File-backed co-located Jolt libraries are required only when Jolt is active.
    for rel in JOLT_FILE_LIBS:
        path = str(dist / rel)
        if expect_jolt_file_libs:
            if path not in path_set:
                errors.append(f"expected file-backed mapping missing: {path}")
        elif path in path_set:
            errors.append(f"forbidden Jolt library mapped: {path}")

    # Custom SDK plugin/provider ELFs are loaded from anonymous memory; they must
    # never appear as file-backed mappings.
    for rel in ANONYMOUS_MODULE_FILES:
        path = str(dist / rel)
        if path in path_set:
            errors.append(f"native SDK module unexpectedly file-mapped: {path}")

    # No plugin .so may be mapped outside the scenario distribution; when Jolt is
    # inactive, no plugin .so at all should be file-backed.
    mapped_plugin_libs = [
        p for p in paths
        if p.endswith(".so") and (inside(p, dist_str + os.sep + "plugins")
                                  or "/plugins/" in p)
    ]
    for p in mapped_plugin_libs:
        if not inside(p, dist_str):
            errors.append(f"plugin .so mapped outside scenario dist: {p}")
    expected_plugin_libs = {str(dist / rel) for rel in JOLT_FILE_LIBS}
    if not expect_jolt_file_libs and mapped_plugin_libs:
        errors.append(f"plugin libraries mapped while Jolt inactive: {mapped_plugin_libs}")

    # Never resolve legacy or deps/ fallbacks, and never path-map the
    # declared provider .so files (they are loaded from anonymous ELF bytes).
    provider_basenames = {"sdk_physics_jolt.so", "sdk_network_stats.so", "sdk_core_vm.so"}
    for p in paths:
        if "/deps/libdj_backend.so" in p or "/deps/libJolt.so" in p:
            errors.append(f"deps/ fallback library mapped: {p}")
        rel = p[len(dist_str) + 1:] if inside(p, dist_str) and p != dist_str else p
        if rel.startswith("sdk/"):
            errors.append(f"legacy sdk/ provider library mapped: {p}")
        if os.path.basename(p) in provider_basenames:
            errors.append(f"legacy/undeclared provider file mapped: {p}")

    # The real Injector and the LuaJIT VM library must come from this dist.
    injector_path = str(dist / "libInjector.so")
    if injector_path not in path_set:
        errors.append(f"real Injector not mapped from scenario dist: {injector_path}")
    vm_path = str(dist / "deps" / "liblua51DS.so")
    if vm_path not in path_set:
        errors.append(f"LuaJIT VM library not mapped from scenario dist: {vm_path}")
    return errors


def verify_private_unsafedata(game_dir: Path, dist: Path) -> list[str]:
    errors: list[str] = []
    unsafed = game_dir / "data" / "unsafedata"
    marker = unsafed / "ds_luajit_injector.path"
    boot = unsafed / "ds_luajit_boot.log"
    expected = str(dist / "libInjector.so")
    try:
        marker_checked = _raw_abs_no_symlinks(marker, "private marker")
        boot_checked = _raw_abs_no_symlinks(boot, "private boot log")
    except Exception as exc:
        return [f"private unsafedata path unsafe: {exc}"]
    if marker_checked != marker or not marker.is_file():
        errors.append(f"private marker missing: {marker}")
    else:
        content = marker.read_text(encoding="utf-8", errors="replace").strip()
        if content != expected:
            errors.append(f"private marker points to {content!r}, expected {expected!r}")
    if boot_checked != boot or not boot.is_file():
        errors.append(f"private boot log missing: {boot}")
    else:
        text = boot.read_text(encoding="utf-8", errors="replace")
        if "source=env_file" not in text:
            errors.append("private boot log lacks source=env_file")
        if expected not in text:
            errors.append("private boot log does not name scenario dist module")
    return errors


def verify_vm_replacement(text: str) -> list[str]:
    errors: list[str] = []
    if "[core.vm] signature + ReplaceLuaModule OK vm=luajit" not in text:
        errors.append("missing LuaJIT core.vm replacement marker")
    if "[core.vm] Attached Lua module (loadlib): liblua51DS.so" not in text:
        errors.append("missing LuaJIT module attach marker")
    if not LUAJIT_VM_LINE.search(text):
        errors.append("missing tab-separated VM type line for LuaJIT")
    if "[native-sdk] loaded module: core.vm" not in text:
        errors.append("missing core.vm native module load marker")
    return errors


def verify_no_vm_replacement(text: str) -> list[str]:
    errors: list[str] = []
    if "signature + ReplaceLuaModule OK" in text or "ReplaceLuaModule OK vm=luajit" in text:
        errors.append("VM replacement unexpectedly ran")
    if "[core.vm] force-running signature + ReplaceLuaModule" in text:
        errors.append("signature/replace path unexpectedly started")
    return errors


def verify_normal_mod_globals(text: str, token_prefix: str = "") -> list[str]:
    errors: list[str] = []
    scrubbed = "LG_INJECT_SCRUBBED"
    leaked = "LG_INJECT_LEAK"
    if scrubbed not in text:
        errors.append(f"normal mod did not report absent injector globals ({scrubbed})")
    if leaked in text:
        errors.append(f"normal mod saw leaked injector globals ({leaked})")
    return errors


def verify_loaded_modules(text: str, expected: Iterable[str]) -> list[str]:
    errors: list[str] = []
    for module_id in expected:
        marker = f"[native-sdk] loaded module: {module_id}"
        if marker not in text:
            errors.append(f"missing loaded module marker: {module_id}")
    return errors


def verify_loaded_modules_absent(text: str, forbidden: Iterable[str]) -> list[str]:
    errors: list[str] = []
    for module_id in forbidden:
        marker = f"[native-sdk] loaded module: {module_id}"
        if marker in text:
            errors.append(f"module unexpectedly loaded: {module_id}")
    return errors


def token_present(text: str, token: str, prefix: str = "") -> bool:
    return f"TOKEN {token}" in text


def format_errors(errors: list[str]) -> str:
    return "\n".join(f"  - {e}" for e in errors)


def print_log_tail(server: ServerProcess, limit: int = 8000) -> None:
    server.logs.poll_files()
    print(tail(server.logs.joined(), limit))


def parse_kv(body: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for part in body.split():
        if "=" in part:
            k, v = part.split("=", 1)
            result[k] = v
    return result
