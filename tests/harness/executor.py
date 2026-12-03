"""Manage the DST dedicated-server environment for a test case."""

from __future__ import annotations

from contextlib import ExitStack, contextmanager
from pathlib import Path
from tempfile import mkdtemp
from typing import Callable, Iterator

from harness.cluster import DEFAULT_SERVER_PORT, remove_persist_tree, write_offline_cluster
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
        self, game_dir: Path, work_dir: Path, cluster: str, shard: str, cleanup: ExitStack
    ) -> None:
        self.game_dir = game_dir
        self.work_dir = work_dir
        self.persist_root = work_dir / "persist"
        self.cluster = cluster
        self.shard = shard
        server_port = free_udp_port(DEFAULT_SERVER_PORT)
        self.shard_log = write_offline_cluster(self.persist_root, cluster, shard, server_port)
        self._cleanup = cleanup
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
    ) -> Iterator[DedicatedProc]:
        if self._running:
            raise RuntimeError("the dedicated shard already has an active launch")
        if not self._staged:
            if not stage_inject_shell(self.game_dir, restore=self._cleanup):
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
            )
            yield proc
        finally:
            try:
                proc.stop(timeout=shutdown_timeout)
            finally:
                self._running = False


@contextmanager
def dedicated_executor(
    cluster: str, *, shard: str = "Master", game_dir: Path | str | None = None,
) -> Iterator[DedicatedExecutor]:
    """Prepare an isolated shard. Keep its saves available between server boots."""
    game_dir = Path(game_dir).resolve() if game_dir is not None else resolve_game_dir()
    exe = find_server_exe(game_dir) if game_dir is not None else None
    if game_dir is None or exe is None:
        raise _MissingDedicatedServer("DST dedicated binary not found")

    print(f"[harness] game_dir={game_dir}")
    print(f"[harness] server_exe={exe}")

    with ExitStack() as cleanup:
        work_dir = Path(mkdtemp(prefix="ds_harness_"))
        cleanup.callback(remove_persist_tree, work_dir)
        yield DedicatedExecutor(game_dir, work_dir, cluster, shard, cleanup)


def run_dedicated_case(case: Callable[..., int], *args: object) -> int:
    """Map environment errors and case results to the existing CLI/CTest codes."""
    try:
        return map_exit(case(*args))
    except _MissingDedicatedServer as exc:
        return map_exit(skip_code(str(exc)))
    except _InjectorSetupFailed as exc:
        print(f"[harness] FAIL: {exc}")
        return 1
