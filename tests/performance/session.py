"""Shared performance session helpers on top of the harness executors."""

from __future__ import annotations

import re
import shutil
import sys
import tempfile
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import Iterator, Mapping

from harness.cluster import remove_persist_tree
from harness.executor import DedicatedExecutor, dedicated_executor
from harness.game_dir import resolve_game_dir
from harness.logs import safe_print

REPO_ROOT = Path(__file__).resolve().parents[2]
MOD_SRC = REPO_ROOT / "Mod"
MOD_FOLDER = "workshop-3444078585"
BENCH_CLUSTER = "PerfBench"
BENCH_SHARD = "Master"
DEFAULT_BASE_WORLD = REPO_ROOT / "builds" / "perf-bench" / "base-world"
DEFAULT_WORK_ROOT = REPO_ROOT / "builds" / "perf-bench"
DEFAULT_WORLD_SEED = 123456
MODULE_LOADED = re.compile(
    r"\[core\.vm\] (?:Attached Lua module \(loadlib\)|Loaded Lua module): (.+)$"
)


def temporary_work_dir(prefix: str) -> Path:
    return Path(tempfile.mkdtemp(prefix=prefix))


def copy_persist(source: Path, destination: Path) -> Path:
    if destination.exists():
        shutil.rmtree(destination)
    shutil.copytree(source, destination)
    return destination


def cleanup_work_dir(path: Path) -> None:
    remove_persist_tree(path)


def reset_dir(path: Path) -> Path:
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True)
    return path


def resolve_game(cli: Path | None = None) -> Path:
    game = resolve_game_dir(cli)
    if game is None:
        raise RuntimeError(
            "DST dedicated server not found; set GAME_DIR=/path/to/Don't Starve Together"
        )
    return game


def module_confirmed(lines: list[str], module: Path) -> bool:
    def normalize(value: str) -> str:
        value = value.replace("\\", "/")
        return value.lower() if sys.platform.startswith("win") else value

    expected = normalize(str(module))
    return any(
        normalize(match.group(1).strip()) == expected
        for line in lines if (match := MODULE_LOADED.search(line))
    )


def prepare_plugin_root(
    work_root: Path, mod_src: Path = MOD_SRC, *,
    exclude: tuple[str, ...] = ("plugin_debug_profiler",),
) -> Path:
    """Copy Mod/plugins into a run-local plugin root.

    plugin_core_vm.so has RUNPATH ``$ORIGIN/../..:$ORIGIN/../../deps``, so the
    plugin-root copy must also expose the Mod root's libInjector.so and deps/.
    Plugin directories must be real copies (the loader rejects symlinks); deps
    and libInjector.so are only resolved by the dynamic loader and can be
    linked or copied to the repo Mod tree.

    By default ``plugin_debug_profiler`` is excluded because its native
    profiler hook currently replaces the engine FrameProfiler push/pop path
    used by ``TheSim:ToggleFrameProfiler()``.
    """
    root = work_root / "plugin-root"
    plugins = root / "plugins"
    if root.exists():
        shutil.rmtree(root)
    plugins.mkdir(parents=True)
    patterns = tuple(exclude) + ("__pycache__", "*.pyc")
    shutil.copytree(
        mod_src / "plugins",
        plugins,
        dirs_exist_ok=True,
        ignore=shutil.ignore_patterns(*patterns),
    )
    for name in ("deps", "libInjector.so"):
        src = mod_src / name
        if not src.exists():
            continue
        dest = root / name
        try:
            dest.symlink_to(src)
        except OSError:
            if src.is_dir():
                shutil.copytree(src, dest)
            else:
                shutil.copy2(src, dest)
    return plugins


def prepare_seed_mod(directory: Path, seed: int) -> Path:
    """Create a tiny worldgen mod that pins GLOBAL.SEED before worldgen_main re-seeds."""
    reset_dir(directory)
    (directory / "modinfo.lua").write_text(
        'name = "Performance benchmark seed"\n'
        'description = "Test-only fixed worldgen seed"\n'
        'author = "DontStarveLuaJIT2 tests"\n'
        'version = "0.0.1"\n'
        'api_version = 10\n'
        'dst_compatible = true\n'
        'all_clients_require_mod = false\n'
        'client_only_mod = false\n'
        'server_only_mod = true\n',
        encoding="utf-8",
    )
    (directory / "modworldgenmain.lua").write_text(
        'local _G = GLOBAL\n'
        'if _G.rawget(_G, "WORLDGEN_MAIN") ~= nil then\n'
        f'    _G.SEED = {int(seed)}\n'
        'end\n',
        encoding="utf-8",
    )
    return directory


def base_world_matches(
    base_world: Path, seed: int, *,
    cluster: str = BENCH_CLUSTER, shard: str = BENCH_SHARD,
) -> bool:
    save = base_world / "DoNotStarveTogether" / cluster / shard / "save"
    meta = base_world / ".world_seed"
    if not (save.is_dir() and meta.is_file()):
        return False
    try:
        return int(meta.read_text(encoding="utf-8").strip()) == int(seed)
    except (OSError, ValueError):
        return False


def ensure_base_world(
    base_world: Path, game: Path, seed: int = DEFAULT_WORLD_SEED, *,
    cluster: str = BENCH_CLUSTER, shard: str = BENCH_SHARD,
) -> Path:
    """Generate the shared offline world once for ``seed``; reuse matching saves."""
    if base_world_matches(base_world, seed, cluster=cluster, shard=shard):
        return base_world

    base_world.parent.mkdir(parents=True, exist_ok=True)
    tmp = base_world.parent / ".base-world-gen"
    remove_persist_tree(tmp)
    tmp.mkdir(parents=True)
    seed_mod = prepare_seed_mod(tmp / "seed-mod", seed)
    logs = ""
    try:
        with dedicated_executor(
            cluster, shard=shard, game_dir=game, work_dir=tmp,
        ) as ex:
            ex.install_mod(seed_mod, "perf_seed")
            with ex.server(force_mods="perf_seed") as proc:
                wait_for(proc, "Skipping portal[", 300,
                         "base-world generation: boot timeout")
                time.sleep(2)
                proc.send_lua("c_shutdown(false)")
                deadline = time.time() + 60
                while time.time() < deadline and proc.alive():
                    time.sleep(0.25)
            logs = proc.logs.joined()
            if base_world.exists():
                shutil.rmtree(base_world)
            shutil.copytree(ex.persist_root, base_world)
    finally:
        remove_persist_tree(tmp)
    match = re.search(r"SEED\s*=\s*(\d+)", logs)
    if match and int(match.group(1)) != int(seed):
        raise RuntimeError(
            f"base-world generation used seed {match.group(1)}, expected {seed}"
        )
    (base_world / ".world_seed").write_text(f"{int(seed)}\n", encoding="utf-8")
    return base_world


def add_benchmark_arguments(parser) -> None:
    parser.add_argument("--game-dir", type=Path, default=None)
    parser.add_argument("--world-seed", type=int, default=DEFAULT_WORLD_SEED,
                        help="fixed worldgen seed for the base world")
    parser.add_argument("--base-world", type=Path, default=None)
    parser.add_argument("--work-root", type=Path, default=None)
    parser.add_argument("--vm", type=Path, default=None,
                        help="optional alternate liblua51DS.so (selected via GAME_LUA_MODULE_NAME)")


def prepare_benchmark_run(args, subdir: str):
    game = resolve_game(args.game_dir)
    base_world = ensure_base_world(
        args.base_world or DEFAULT_BASE_WORLD, game, args.world_seed
    )
    work_root = args.work_root or (DEFAULT_WORK_ROOT / subdir)
    work_root.mkdir(parents=True, exist_ok=True)
    plugin_root = prepare_plugin_root(work_root)
    vm = None
    if args.vm is not None:
        vm = args.vm.resolve()
        if not vm.is_file():
            raise RuntimeError(f"VM library does not exist: {vm}")
    return game, base_world, work_root, plugin_root, vm


def benchmark_env(
    plugin_root: Path, vm: Path | None = None,
    extra: Mapping[str, str] | None = None,
) -> dict[str, str]:
    env = {
        "DS_LUAJIT_PLUGIN_DIR": str(plugin_root),
        "log_level": "info",
    }
    if vm is not None:
        env["GAME_LUA_MODULE_NAME"] = str(vm)
    if extra:
        env.update({str(key): str(value) for key, value in extra.items()})
    return env


@contextmanager
def modded_server_session(
    game: Path, base_world: Path, plugin_root: Path, work_root: Path,
    *, tag: str, round_idx: int, label: str,
    extra_env: Mapping[str, str] | None = None,
    vm: Path | None = None,
    mod_src: Path = MOD_SRC,
    mod_folder: str = MOD_FOLDER,
    cluster: str = BENCH_CLUSTER,
    shard: str = BENCH_SHARD,
    mod_options: dict[str, dict[str, object]] | None = None,
    boot_timeout: float = 300.0,
) -> Iterator[tuple[DedicatedExecutor, object, Path, Path]]:
    env = benchmark_env(plugin_root, vm, extra_env)
    work = reset_dir(work_root / f"{tag}-{round_idx}-{label}")
    persist = work / "persist"
    shutil.copytree(base_world, persist)
    for old in (persist / "DoNotStarveTogether").glob("profile*.json"):
        old.unlink()
    with executor_session(
        game, cluster=cluster, shard=shard, work_dir=work,
        pause_when_empty=False, enabled_mods=(mod_folder,),
        mod_options=mod_options,
    ) as ex:
        ex.install_mod(mod_src, mod_folder)
        with ex.server(force_mods=mod_folder, extra_env=env) as proc:
            wait_for(proc, "Skipping portal[", boot_timeout, "boot timeout")
            if vm is not None and not module_confirmed(proc.lines, vm):
                raise RuntimeError(
                    f"requested VM was not confirmed in the server log: {vm}"
                )
            time.sleep(2)
            yield ex, proc, work, persist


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
