"""Launch the DST dedicated server for harness tests.

The persistent storage root is caller-supplied (typically an isolated temp
tree instead of ``APP:Klei/``) and the mod list is forced through the
``force_enable_mods`` process environment, which
``InjectorConfig::getEnvOrCmdValue`` prefers over ``-force_enable_mods=`` CLI.

Stdout and all log files the run may touch are tailed by :class:`LogWatcher`.
"""

from __future__ import annotations

import os
import subprocess
import threading
import time
from contextlib import suppress
from pathlib import Path
from threading import Thread
from typing import Callable, List, Optional

from harness.game_dir import find_server_exe
from harness.inject_env import build_inject_env
from harness.logs import LogWatcher, safe_print

SHUTDOWN_TIMEOUT = 30.0
KILL_WAIT_TIMEOUT = 10.0
STDOUT_DRAIN_TIMEOUT = 2.0
FATAL_PATTERNS = ("Access violation", "EXCEPTION_ACCESS_VIOLATION", "Fatal Error", "pure virtual")


class DedicatedProc:
    def __init__(self) -> None:
        self.name = "dedicated"
        self.proc: Optional[subprocess.Popen] = None
        self.exe: Optional[Path] = None
        self.started_at: Optional[float] = None
        self.observations: list[tuple[float, str]] = []
        self.on_observe: Optional[Callable] = None
        self.fatal = False
        self.observation_error: Optional[str] = None
        self._observation_lock = threading.Lock()
        self.logs = LogWatcher(on_line=self._observe)
        self._stdout_reader: Optional[Thread] = None
        self._reported_exit = False

    def _observe(self, line: str) -> None:
        observed_at = time.perf_counter()
        if self.on_observe is not None:
            try:
                self.on_observe(self, observed_at, line)
            except Exception as exc:
                self.observation_error = f"{type(exc).__name__}: {exc}"
                self.fatal = True
        with self._observation_lock:
            self.observations.append((observed_at, line))
        if any(pattern.lower() in line.lower() for pattern in FATAL_PATTERNS):
            self.fatal = True

    @property
    def lines(self) -> list[str]:
        return self.logs.snapshot()

    def elapsed_until(self, marker: str) -> Optional[float]:
        if self.started_at is None:
            return None
        with self._observation_lock:
            for observed_at, line in self.observations:
                if marker in line:
                    return observed_at - self.started_at
        return None

    def start(
        self,
        game_dir: Path,
        persist_root: Path,
        cluster: str,
        shard: str = "Master",
        force_mods: str = "",
        extra_env: Optional[dict] = None,
        extra_args: Optional[List[str]] = None,
        on_observe: Optional[Callable] = None,
    ) -> None:
        exe = find_server_exe(game_dir)
        if exe is None:
            raise RuntimeError(f"dedicated server binary not found under {game_dir}")

        env = os.environ.copy()
        env.update(build_inject_env(game_dir, extra_env))
        env["force_enable_mods"] = force_mods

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
            shard,
            "-backup_log_count",
            "0",
            "-backup_log_period",
            "0",
            "-sigprefix",
            "DST_Master",
            f"-force_enable_mods={force_mods}",
        ]
        # Caller-supplied injector/engine switches (e.g. -DontStarveInjectorDisable).
        if extra_args:
            cmd.extend(extra_args)
        # Extra engine args for repro configurations (e.g. -ugc_directory <steam>).
        if _extra := os.environ.get("HARNESS_EXTRA_ARGS"):
            import shlex
            cmd.extend(shlex.split(_extra))
        safe_print(f"[harness] launch: {' '.join(cmd)}")
        safe_print(f"[harness] cwd={exe.parent} force_enable_mods={force_mods}")

        self.exe = exe
        self.on_observe = on_observe
        self.logs.watch_file(persist_root / "DoNotStarveTogether" / cluster / shard / "server_log.txt")
        self.logs.watch_file(exe.parent / "DontStarveInjector_server.log")
        self.logs.watch_file(exe.parent / "DontStarveInjector_server_master.log")
        self.started_at = time.perf_counter()
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            cwd=str(exe.parent),
            env=env,
            text=False,
        )
        self._stdout_reader = self.logs.attach_stdout(self.proc)

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def exit_code(self) -> Optional[int]:
        """Process return code, or None while it is still running."""
        return None if self.proc is None else self.proc.poll()

    def send_lua(self, code: str) -> None:
        if self.proc is None or self.proc.stdin is None:
            return
        try:
            self.proc.stdin.write((code.strip() + "\n").encode("utf-8"))
            self.proc.stdin.flush()
            safe_print(f"[harness:stdin] {code.strip()}")
        except (BrokenPipeError, OSError) as exc:
            safe_print(f"[harness] stdin failed: {exc}")

    def stop(
        self, timeout: float = SHUTDOWN_TIMEOUT, *, graceful_lua: Optional[str] = "c_shutdown(true)",
    ) -> int:
        """Optionally send a shutdown command, then wait and kill; no-op if unused."""
        if self.proc is None:
            return 0
        if self.alive():
            if graceful_lua:
                self.send_lua(graceful_lua)
            try:
                self.proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=KILL_WAIT_TIMEOUT)
        code = self.proc.returncode if self.proc.returncode is not None else -1
        if not self._reported_exit:
            if self.proc.stdin is not None:
                with suppress(OSError):
                    self.proc.stdin.close()
            if self._stdout_reader is not None:
                self._stdout_reader.join(timeout=STDOUT_DRAIN_TIMEOUT)
            if self.proc.stdout is not None and (
                self._stdout_reader is None or not self._stdout_reader.is_alive()
            ):
                self.proc.stdout.close()
            self.logs.poll_files()
            self._reported_exit = True
            safe_print(f"[harness] server exit code={code}")
        return code
