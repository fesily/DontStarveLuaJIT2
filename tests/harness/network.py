"""DST process launching and fixture ownership for client and loopback tests."""

from __future__ import annotations

import io
import math
import os
import subprocess
import sys
import threading
import time
from contextlib import ExitStack, contextmanager, suppress
from pathlib import Path
from tempfile import mkdtemp
from typing import Callable, Iterator

from harness.cluster import (
    remove_persist_tree,
    write_offline_cluster,
)
from harness.game_dir import find_client_exe, find_server_exe, repo_root
from harness.inject_env import build_inject_env, stage_inject_shell
from harness.logs import safe_print
from harness.mods import fixture_params, injected_mod, write_test_params
from harness.ports import free_udp_port
from harness.resources import temporary_path

READY = "Telling Client our new session identifier"
TOKEN_PREFIX = "[lc_probe] TOKEN "
FATAL_PATTERNS = ("Access violation", "EXCEPTION_ACCESS_VIOLATION", "Fatal Error", "pure virtual")
INJECT_LOG_MARKERS = {
    "LG_CLIENT_INJECT_OK": ("[core.vm]", "signature + ReplaceLuaModule OK"),
    "LG_CLIENT_PLUGINS_OK": ("[native-sdk] loaded module:", "core.vm"),
}


def client_probe(game: Path):
    return injected_mod(game, repo_root() / "tests/plugin_client/probe_mod", "plugin_lc_probe")


def stress_bot(game: Path):
    return injected_mod(
        game, repo_root() / "tests/stress_test_mod", "stress_test_bot",
        files=("modinfo.lua", "modmain.lua"),
    )


class LogProcess:
    def __init__(self, name: str):
        self.name = name
        self.proc: subprocess.Popen | None = None
        self.lines: list[str] = []
        self.tokens: set[str] = set()
        self.token_bodies: dict[str, str] = {}
        self.token_values: dict[str, list[str]] = {}
        self.fatal = False
        self._thread: threading.Thread | None = None
        self.started_at: float | None = None
        self.observations: list[tuple[float, str]] = []
        self._observation_lock = threading.Lock()
        self.on_observe: Callable | None = None
        self.observation_error: str | None = None

    def observe(self, line: str) -> None:
        observed_at = time.perf_counter()
        if self.on_observe:
            try:
                self.on_observe(self, observed_at, line)
            except Exception as exc:
                self.observation_error = f"{type(exc).__name__}: {exc}"
                self.fatal = True
        # Observers must record measurements before readiness is visible.
        with self._observation_lock:
            self.observations.append((observed_at, line))
            self.lines.append(line)

    def elapsed_until(self, marker: str) -> float | None:
        if self.started_at is None:
            return None
        needles = INJECT_LOG_MARKERS.get(marker)
        with self._observation_lock:
            for observed_at, line in self.observations:
                if marker in line or (needles and all(needle in line for needle in needles)):
                    return observed_at - self.started_at
        return None

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def _read(self) -> None:
        assert self.proc is not None and self.proc.stdout is not None
        with io.TextIOWrapper(self.proc.stdout, encoding="utf-8", errors="replace") as reader:
            for line in reader:
                line = line.rstrip("\n\r")
                self.observe(line)
                safe_print(f"[{self.name}] {line}")
                if TOKEN_PREFIX in line:
                    parts = line.split(TOKEN_PREFIX, 1)[1].split(None, 1)
                    if parts:
                        token = parts[0]
                        body = parts[1].strip() if len(parts) > 1 else ""
                        self.token_bodies[token] = body
                        self.token_values.setdefault(token, []).append(body)
                        self.tokens.add(token)
                        safe_print(f"[lc] log-token {token} {body}".rstrip())
                for token, needles in INJECT_LOG_MARKERS.items():
                    if token not in self.tokens and all(needle in line for needle in needles):
                        self.token_bodies.setdefault(token, "injector log")
                        self.tokens.add(token)
                        safe_print(f"[lc] log-token {token} (injector log marker)")
                if any(pattern.lower() in line.lower() for pattern in FATAL_PATTERNS):
                    self.fatal = True

    def start(self, command: list[str], *, cwd: Path, env: dict, stdin: int) -> None:
        self.started_at = time.perf_counter()
        self.proc = subprocess.Popen(
            command, stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            cwd=str(cwd), env=env, text=False,
        )
        try:
            self._thread = threading.Thread(target=self._read, daemon=True)
            self._thread.start()
        except BaseException:
            self.proc.kill()
            self.proc.wait()
            self.proc.stdout.close()
            if self.proc.stdin is not None:
                self.proc.stdin.close()
            raise

    def stop(self, graceful_lua: str | None = None, timeout: float | None = None) -> int:
        if self.proc is None:
            return 0
        if self.alive():
            if graceful_lua and self.proc.stdin:
                with suppress(OSError):
                    self.proc.stdin.write((graceful_lua.strip() + "\n").encode("utf-8"))
                    self.proc.stdin.flush()
            if timeout is None:
                timeout = min(15, float(os.environ.get("LC_T_SHUTDOWN", "60")))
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
            with suppress(OSError):
                self.proc.stdin.close()
        if self._thread:
            self._thread.join(timeout=2)
        code = self.proc.returncode if self.proc.returncode is not None else -1
        safe_print(f"[lc] {self.name} exit code={code}")
        return code


def _launch(name: str, command: list[str], game: Path, extra_env: dict | None,
            on_observe: Callable | None, stdin: int, *,
            configure_injector: bool = True) -> LogProcess:
    launch_env = build_inject_env(game, extra=extra_env) if configure_injector else extra_env or {}
    env = dict(os.environ, AppVersionDevPatch="1")
    env.update({key: str(value) for key, value in launch_env.items()})
    safe_print(f"[lc] {name}: {' '.join(command)}")
    safe_print(f"[lc] {name} launch env: {sorted(launch_env)}")
    process = LogProcess(name)
    process.on_observe = on_observe
    process.start(command, cwd=Path(command[0]).parent, env=env, stdin=stdin)
    return process


def start_dedicated(
    game_dir: Path, cluster: str, persist_root: Path, extra_env: dict | None = None,
    on_observe: Callable | None = None,
) -> LogProcess:
    exe = find_server_exe(game_dir)
    if exe is None:
        raise FileNotFoundError(f"DST dedicated binary not found under {game_dir}")
    command = [
        str(exe.resolve()), "-offline", "-persistent_storage_root", str(persist_root),
        "-conf_dir", "DoNotStarveTogether", "-cluster", cluster, "-shard", "Master",
        "-backup_log_count", "3", "-backup_log_period", "0", "-sigprefix", "DST_Master",
    ]
    return _launch("dedicated", command, game_dir, extra_env, on_observe, subprocess.PIPE)


def ensure_steam_appid(game_dir: Path, cleanup: ExitStack | None = None) -> None:
    appid = game_dir / "bin64" / "steam_appid.txt"
    if appid.exists():
        return
    try:
        if cleanup is not None:
            cleanup.enter_context(temporary_path(appid))
        appid.write_text("322330", encoding="ascii")
        safe_print(f"[lc] wrote {appid}")
    except OSError as exc:
        print(f"[lc] WARN: cannot write {appid}: {exc}", file=sys.stderr)


def _validate_isolated_persist_root(persist_root: Path | None) -> Path:
    if persist_root is None or str(persist_root).strip() == "":
        raise ValueError("start_client requires an explicit isolated persist_root")
    resolved = Path(persist_root).resolve(strict=False)
    forbidden = [
        Path.home() / "Documents" / "Klei",
        Path.home() / ".klei",
        Path.home() / "Library" / "Application Support" / "Klei",
    ]
    klei_root = os.environ.get("KLEI_ROOT", "").strip()
    if klei_root:
        forbidden.append(Path(klei_root))
    case_insensitive = os.name == "nt" or sys.platform == "darwin"
    candidate = os.path.normcase(str(resolved))
    if case_insensitive:
        candidate = candidate.casefold()
    for root in forbidden:
        resolved_forbidden = root.resolve(strict=False)
        forbidden_text = os.path.normcase(str(resolved_forbidden))
        if case_insensitive:
            forbidden_text = forbidden_text.casefold()
        prefix = forbidden_text.rstrip(os.sep) + os.sep
        if candidate == forbidden_text or candidate.startswith(prefix):
            raise ValueError(f"start_client refuses real user Klei persistence root: {resolved}")
        if resolved_forbidden.exists():
            for path in (resolved, *resolved.parents):
                if path.exists() and os.path.samefile(path, resolved_forbidden):
                    raise ValueError(f"start_client refuses real user Klei persistence root: {resolved}")
    return resolved


def _seed_isolated_client_ini(persist_root: Path) -> None:
    config_dir = persist_root / "DoNotStarveTogether"
    config_dir.mkdir(parents=True, exist_ok=True)
    ini = config_dir / "client.ini"
    if not ini.exists():
        ini.write_text("[MISC]\nwarn_mods_enabled = false\n", encoding="ascii")


def _stage_fixture_params(game_dir: Path, force_mods: str, extra_env: dict | None) -> None:
    """Refresh ``test_params.lua`` for every staged fixture mod about to launch.

    Only fixtures that already carry the generated file (``injected_mod`` writes
    it) are touched, so workshop and user mods are never modified.
    """
    params = fixture_params(extra_env)
    for folder in force_mods.split(";"):
        dest = game_dir / "mods" / folder
        if (dest / "test_params.lua").is_file():
            write_test_params(dest, params)


def start_client(
    game_dir: Path, force_mods: str, extra_env: dict | None = None,
    persist_root: Path | None = None, on_observe: Callable | None = None,
    *, name: str = "client", configure_injector: bool = True,
) -> LogProcess:
    exe = find_client_exe(game_dir)
    if exe is None:
        raise FileNotFoundError(f"DST client binary not found under {game_dir}")
    persist_root = _validate_isolated_persist_root(persist_root)
    ensure_steam_appid(game_dir)
    _stage_fixture_params(game_dir, force_mods, extra_env)
    command = [str(exe.resolve()), "-debug_random_data", "-offline", f"-force_enable_mods={force_mods}"]
    command.extend(["-persistent_storage_root", str(persist_root)])
    return _launch(name, command, game_dir, extra_env, on_observe, subprocess.DEVNULL,
                   configure_injector=configure_injector)


def wait_dedicated_ready(process: LogProcess, timeout: float) -> bool:
    # The bot's connection window starts after worldgen completes.
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not process.alive():
            print("[lc] dedicated died before ready", file=sys.stderr)
            return False
        if any(READY in line for line in process.lines):
            safe_print(f"[lc] dedicated ready marker: {READY}")
            return True
        time.sleep(0.5)
    print("[lc] dedicated ready timeout", file=sys.stderr)
    return False


def wait_tokens(process: LogProcess, names: tuple[str, ...], timeout: float) -> bool:
    pending = set(names)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.fatal or not process.alive():
            print(f"[lc] client died or logged a fatal error; pending={pending}", file=sys.stderr)
            return False
        for token in pending.intersection(process.tokens):
            safe_print(f"[lc] got {token}")
            pending.remove(token)
        if not pending:
            return True
        time.sleep(0.5)
    print(f"[lc] timeout waiting tokens: {pending}", file=sys.stderr)
    return False


class ClientExecutor:
    """Own client launches in an existing DST install."""

    def __init__(self, game: Path, cleanup: ExitStack):
        self.game = game
        self._cleanup = cleanup
        self._next_client_id = 1

    def start_local_server(self, cluster: str) -> tuple[LogProcess, int]:
        persist = Path(mkdtemp(prefix="ds_lc_smoke_"))
        self._cleanup.callback(remove_persist_tree, persist)
        port = free_udp_port(10999)
        write_offline_cluster(persist, cluster, server_port=port)
        safe_print(f"[lc] persist root: {persist} (server_port={port})")
        server = start_dedicated(self.game, cluster, persist)
        self._cleanup.callback(server.stop, graceful_lua="c_shutdown(true)")
        return server, port

    def client(
        self, force_mods: str, extra_env: dict | None = None, *,
        persist_root: Path | None = None,
    ) -> LogProcess:
        if persist_root is None:
            persist_root = Path(mkdtemp(prefix="ds_client_"))
            self._cleanup.callback(remove_persist_tree, persist_root)
        persist_root = _validate_isolated_persist_root(persist_root)
        _seed_isolated_client_ini(persist_root)
        client = start_client(
            self.game, force_mods, extra_env, persist_root=persist_root,
        )
        self._cleanup.callback(client.stop)
        return client

    def start_clients(
        self, count: int, force_mods: str, extra_env: dict | None = None, *,
        interval: float = 0, configure_injector: bool = True,
    ) -> list[LogProcess]:
        """Launch an isolated batch, rolling back that batch on a launch error."""
        if count < 0:
            raise ValueError("client count must be nonnegative")
        if not math.isfinite(interval) or interval < 0:
            raise ValueError("client launch interval must be finite and nonnegative")
        if count == 0:
            return []

        clients = []
        with ExitStack() as batch:
            ensure_steam_appid(self.game, batch)
            root = Path(mkdtemp(prefix="ds_clients_"))
            batch.callback(remove_persist_tree, root)
            for index in range(count):
                name = f"client-{self._next_client_id}"
                self._next_client_id += 1
                persist = root / name
                persist.mkdir()
                _seed_isolated_client_ini(persist)
                client = start_client(
                    self.game, force_mods, extra_env, persist_root=persist, name=name,
                    configure_injector=configure_injector,
                )
                batch.callback(client.stop, timeout=0)
                clients.append(client)
                if interval and index + 1 < count:
                    time.sleep(interval)
            self._cleanup.enter_context(batch.pop_all())
        return clients


@contextmanager
def client_executor(game: Path, *, loopback: bool) -> Iterator[ClientExecutor | None]:
    with ExitStack() as cleanup:
        if not stage_inject_shell(game, restore=cleanup):
            yield None
            return
        ensure_steam_appid(game, cleanup)
        cleanup.enter_context(client_probe(game))
        # Staged in both modes: a stale copy left in the game's mods dir
        # installs its own resume hook and defeats the probe's lobby pick.
        cleanup.enter_context(stress_bot(game))
        yield ClientExecutor(game, cleanup)
