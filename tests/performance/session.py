"""Shared performance session helpers on top of the harness executors."""

from __future__ import annotations

import shutil
import sys
import tempfile
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import Iterator

from harness.cluster import remove_persist_tree
from harness.executor import DedicatedExecutor, dedicated_executor
from harness.game_dir import resolve_game_dir
from harness.logs import safe_print


def temporary_work_dir(prefix: str) -> Path:
    return Path(tempfile.mkdtemp(prefix=prefix))


def copy_persist(source: Path, destination: Path) -> Path:
    if destination.exists():
        shutil.rmtree(destination)
    shutil.copytree(source, destination)
    return destination


def cleanup_work_dir(path: Path) -> None:
    remove_persist_tree(path)


def resolve_game(cli: Path | None = None) -> Path:
    game = resolve_game_dir(cli)
    if game is None:
        raise RuntimeError(
            "DST dedicated server not found; set GAME_DIR=/path/to/Don't Starve Together"
        )
    return game


@contextmanager
def temporary_executor_session(
    game: Path, *, cluster: str, shard: str = "Master",
    server_port: int | None = None, pause_when_empty: bool = True,
    enabled_mods: tuple[str, ...] = (), stage_shell: bool = True,
    mod_options: dict[str, dict[str, object]] | None = None,
    prefix: str = "ds_perf_",
) -> Iterator[DedicatedExecutor]:
    work = temporary_work_dir(prefix)
    try:
        with executor_session(
            game, cluster=cluster, work_dir=work, shard=shard,
            server_port=server_port, pause_when_empty=pause_when_empty,
            enabled_mods=enabled_mods, stage_shell=stage_shell,
            mod_options=mod_options,
        ) as executor:
            yield executor
    finally:
        cleanup_work_dir(work)


@contextmanager
def executor_session(
    game: Path, *, cluster: str, work_dir: Path, shard: str = "Master",
    server_port: int | None = None, pause_when_empty: bool = True,
    enabled_mods: tuple[str, ...] = (), stage_shell: bool = True,
    mod_options: dict[str, dict[str, object]] | None = None,
) -> Iterator[DedicatedExecutor]:
    with ExitStack() as stack:
        executor = stack.enter_context(dedicated_executor(
            cluster, shard=shard, game_dir=game, work_dir=work_dir,
            server_port=server_port, pause_when_empty=pause_when_empty,
            enabled_mods=enabled_mods, stage_shell=stage_shell,
            mod_options=mod_options,
        ))
        yield executor


def wait_for(proc, pattern: str, timeout: float, message: str) -> None:
    if proc.logs.wait_any([pattern], timeout, stop=lambda: not proc.alive()) is None:
        safe_print(f"[perf] FAIL: {message}")
        raise RuntimeError(message)
