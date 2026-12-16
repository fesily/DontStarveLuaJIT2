"""Manage the DST dedicated-server environment for a test case."""

from __future__ import annotations

from contextlib import ExitStack, contextmanager
from pathlib import Path
from tempfile import mkdtemp
from typing import Callable, Iterator

from harness.cluster import (
    DEFAULT_SERVER_PORT,
    remove_persist_tree,
    write_modoverrides,
    write_offline_cluster,
)
from harness.game_dir import find_server_exe, resolve_game_dir
from harness.inject_env import stage_inject_shell
from harness.launch import SHUTDOWN_TIMEOUT, DedicatedProc
from harness.mods import injected_mod
from harness.ports import free_udp_port
from harness.skip import map_exit, skip_code


class _MissingDedicatedServer(RuntimeError):
    pass


class _InjectorSetupFailed(RuntimeError):
    pass


class DedicatedExecutor:
    """Own a work tree, test mods and successive boots of a single shard."""

    def __init__(
        self, game_dir: Path, work_dir: Path, cluster: str, shard: str, cleanup: ExitStack,
        *, server_port: int | None = None, pause_when_empty: bool = True,
        enabled_mods: tuple[str, ...] = (), stage_shell: bool = True,
        mod_options: dict[str, dict[str, object]] | None = None,
    ) -> None:
        self.game_dir = game_dir
        self.work_dir = work_dir
        self.persist_root = work_dir / "persist"
        self.cluster = cluster
        self.shard = shard
        if server_port is None:
            server_port = free_udp_port(DEFAULT_SERVER_PORT)
        self.server_port = server_port
        self.shard_log = write_offline_cluster(
            self.persist_root, cluster, shard, server_port,
            pause_when_empty=pause_when_empty,
        )
        if enabled_mods:
            write_modoverrides(
                self.persist_root, cluster, enabled_mods, options=mod_options)
        self._cleanup = cleanup
        self._stage_shell = stage_shell
        self._staged = False
        self._running = False

    def install_mod(self, src: Path, folder: str) -> Path:
        return self._cleanup.enter_context(injected_mod(self.game_dir, src, folder))

    @contextmanager
    def server(
        self,
        *,
        force_mods: str = "",
        extra_env: dict | None = None,
        extra_args: list[str] | None = None,
        shutdown_timeout: float = SHUTDOWN_TIMEOUT,
        shutdown_graceful: str | None = "c_shutdown(true)",
        on_observe: Callable | None = None,
    ) -> Iterator[DedicatedProc]:
        if self._running:
            raise RuntimeError("the dedicated shard already has an active launch")
        if not self._staged:
            if self._stage_shell and not stage_inject_shell(
                    self.game_dir, restore=self._cleanup):
                raise _InjectorSetupFailed("injector shell/real module missing (game is present)")
            self._staged = True

        # Keep the save across boots, but collect only this launch's shard log.
        self.shard_log.unlink(missing_ok=True)
        proc = DedicatedProc()
        self._running = True
        try:
            proc.start(
                self.game_dir, self.persist_root, self.cluster, self.shard,
                force_mods=force_mods, extra_env=extra_env, extra_args=extra_args,
                on_observe=on_observe,
            )
            yield proc
        finally:
            try:
                proc.stop(timeout=shutdown_timeout, graceful_lua=shutdown_graceful)
            finally:
                self._running = False


@contextmanager
def dedicated_executor(
    cluster: str, *, shard: str = "Master", game_dir: Path | str | None = None,
    work_dir: Path | str | None = None, server_port: int | None = None,
    pause_when_empty: bool = True, enabled_mods: tuple[str, ...] = (),
    stage_shell: bool = True,
    mod_options: dict[str, dict[str, object]] | None = None,
) -> Iterator[DedicatedExecutor]:
    """Prepare an isolated shard. Keep its saves available between server boots.

    A caller-supplied ``work_dir`` is never removed here; its owner controls
    lifetime and preservation. Without one, a temporary tree is created and
    removed on exit.
    """
    game_dir = Path(game_dir).resolve() if game_dir is not None else resolve_game_dir()
    exe = find_server_exe(game_dir) if game_dir is not None else None
    if game_dir is None or exe is None:
        raise _MissingDedicatedServer("DST dedicated binary not found")

    print(f"[harness] game_dir={game_dir}")
    print(f"[harness] server_exe={exe}")

    with ExitStack() as cleanup:
        if work_dir is None:
            owned = Path(mkdtemp(prefix="ds_harness_"))
            cleanup.callback(remove_persist_tree, owned)
        else:
            owned = Path(work_dir)
            owned.mkdir(parents=True, exist_ok=True)
        yield DedicatedExecutor(
            game_dir, owned, cluster, shard, cleanup,
            server_port=server_port, pause_when_empty=pause_when_empty,
            enabled_mods=enabled_mods, stage_shell=stage_shell,
            mod_options=mod_options,
        )


def run_dedicated_case(case: Callable[..., int], *args: object) -> int:
    """Map environment errors and case results to the existing CLI/CTest codes."""
    try:
        return map_exit(case(*args))
    except _MissingDedicatedServer as exc:
        return map_exit(skip_code(str(exc)))
    except _InjectorSetupFailed as exc:
        print(f"[harness] FAIL: {exc}")
        return 1
