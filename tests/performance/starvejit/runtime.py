"""Shared runtime for the StarveJIT direct-bridge/ccall benchmark tools."""

from __future__ import annotations

import re
import shutil
import sys
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

STARVEJIT_DIR = Path(__file__).resolve().parent
PERF_DIR = STARVEJIT_DIR.parent
TESTS_DIR = PERF_DIR.parent
REPO_ROOT = TESTS_DIR.parent
for _path in (PERF_DIR, TESTS_DIR):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from harness.cluster import remove_persist_tree  # noqa: E402
from harness.executor import dedicated_executor  # noqa: E402
from harness.game_dir import resolve_game_dir  # noqa: E402
from results import write_results  # noqa: E402
from session import executor_session, wait_for  # noqa: E402
from starvejit.scenes import parse_check_line  # noqa: E402

MOD_SRC = REPO_ROOT / "Mod"
FOLDER = "workshop-3444078585"
CLUSTER = "SjStress"
SHARD = "Master"
DEFAULT_BASE_WORLD = REPO_ROOT / "builds" / "starvejit-bench" / "base-world"
DEFAULT_WORK_ROOT = REPO_ROOT / "builds" / "starvejit-bench"
DEFAULT_WORLD_SEED = 123456

ARM_ENV = {
    "off": ("0", "0"),
    "direct": ("0", "1"),
    "ccall": ("1", "0"),
    "full": ("1", "1"),
}


@dataclass
class ArmRun:
    executor: object
    proc: object
    work: Path
    env: dict
    arm: str
    round: int
    ccall: str
    direct: str


def game_dir(cli: Path | None = None) -> Path:
    path = resolve_game_dir(cli)
    if path is None:
        raise RuntimeError(
            "DST dedicated server not found; set GAME_DIR=/path/to/Don't Starve Together"
        )
    return path


def reset_dir(path: Path) -> Path:
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True)
    return path


def prepare_plugin_root(work_root: Path, mod_src: Path = MOD_SRC) -> Path:
    """Copy Mod/plugins without plugin_debug_profiler (it shadows the frame profiler).

    plugin_core_vm.so has RUNPATH ``$ORIGIN/../..:$ORIGIN/../../deps``, so the
    plugin-root copy must also expose the Mod root's libInjector.so and deps/.
    Plugin directories must be real copies (the loader rejects symlinks); deps
    and libInjector.so are only resolved by the dynamic loader and can be
    linked or copied to the repo Mod tree.
    """
    root = work_root / "plugin-root"
    plugins = root / "plugins"
    if root.exists():
        shutil.rmtree(root)
    plugins.mkdir(parents=True)
    shutil.copytree(
        mod_src / "plugins",
        plugins,
        dirs_exist_ok=True,
        ignore=shutil.ignore_patterns("plugin_debug_profiler", "__pycache__", "*.pyc"),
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
        'name = "StarveJIT benchmark seed"\n'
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


def base_world_matches(base_world: Path, seed: int) -> bool:
    save = base_world / "DoNotStarveTogether" / CLUSTER / SHARD / "save"
    meta = base_world / ".world_seed"
    if not (save.is_dir() and meta.is_file()):
        return False
    try:
        return int(meta.read_text(encoding="utf-8").strip()) == int(seed)
    except (OSError, ValueError):
        return False


def ensure_base_world(base_world: Path, game: Path,
                      seed: int = DEFAULT_WORLD_SEED) -> Path:
    """Generate the shared offline world once for ``seed``; reuse matching saves."""
    if base_world_matches(base_world, seed):
        return base_world

    base_world.parent.mkdir(parents=True, exist_ok=True)
    tmp = base_world.parent / ".base-world-gen"
    remove_persist_tree(tmp)
    tmp.mkdir(parents=True)
    seed_mod = prepare_seed_mod(tmp / "seed-mod", seed)
    logs = ""
    try:
        with dedicated_executor(
            CLUSTER, shard=SHARD, game_dir=game, work_dir=tmp,
        ) as ex:
            ex.install_mod(seed_mod, "sj_seed")
            with ex.server(force_mods="sj_seed") as proc:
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


def registration_counts(logs) -> list[int]:
    logs.poll_files()
    return [
        int(m)
        for m in re.findall(
            r"direct bridge: registered (\d+) intrinsics", logs.joined()
        )
    ]


def run_check(proc, script: str, scene: str,
              marker: str = "SJ_CHECK", timeout: float = 30.0) -> dict:
    """Run a check script over the stdin console and parse its printed result."""
    if marker != "SJ_CHECK":
        script = script.replace("SJ_CHECK", marker, 1)
    proc.send_lua(script)
    if proc.logs.wait_any([marker + "\t"], timeout,
                          stop=lambda: not proc.alive()) is None:
        return {}
    return parse_check_line(proc.logs.joined(), scene, marker)


def parse_arms(value: str) -> list[str]:
    arms = [arm.strip() for arm in value.split(",") if arm.strip()]
    if not arms:
        raise ValueError("at least one arm is required")
    unknown = [arm for arm in arms if arm not in ARM_ENV]
    if unknown:
        raise ValueError(f"unknown arm(s): {', '.join(unknown)}")
    if len(set(arms)) != len(arms):
        raise ValueError("duplicate arm(s)")
    return arms


def add_common_arguments(parser) -> None:
    parser.add_argument("--game-dir", type=Path, default=None)
    parser.add_argument("--world-seed", type=int, default=DEFAULT_WORLD_SEED,
                        help="fixed worldgen seed for the base world")
    parser.add_argument("--base-world", type=Path, default=None)
    parser.add_argument("--work-root", type=Path, default=None)
    parser.add_argument("--vm", type=Path, default=None,
                        help="optional alternate liblua51DS.so (selected via GAME_LUA_MODULE_NAME)")


def prepare_run(args, subdir: str):
    game = game_dir(args.game_dir)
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


def arm_env(arm: str, plugin_root: Path, vm: Path | None = None) -> tuple[str, str, dict]:
    ccall, direct = ARM_ENV[arm]
    env = {
        "DS_LUAJIT_PLUGIN_DIR": str(plugin_root),
        "DS_LUAJIT_CCALL": ccall,
        "DS_LUAJIT_DIRECT_BRIDGE": direct,
        "log_level": "info",
    }
    if vm is not None:
        env["GAME_LUA_MODULE_NAME"] = str(vm)
    return ccall, direct, env


@contextmanager
def arm_session(
    game: Path, base_world: Path, plugin_root: Path, work_root: Path,
    arm: str, round_idx: int, tag: str, *, vm: Path | None = None,
) -> Iterator[ArmRun]:
    ccall, direct, env = arm_env(arm, plugin_root, vm)
    work = reset_dir(work_root / f"{tag}-{round_idx}-{arm}")
    persist = work / "persist"
    shutil.copytree(base_world, persist)
    for old in (persist / "DoNotStarveTogether").glob("profile*.json"):
        old.unlink()
    with executor_session(
        game, cluster=CLUSTER, shard=SHARD, work_dir=work,
        pause_when_empty=False, enabled_mods=(FOLDER,),
    ) as ex:
        ex.install_mod(MOD_SRC, FOLDER)
        with ex.server(force_mods=FOLDER, extra_env=env) as proc:
            wait_for(proc, "Skipping portal[", 300, "boot timeout")
            if vm is not None:
                expected = str(vm)
                if not any(
                    expected in line and (
                        "Attached Lua module" in line or "Loaded Lua module" in line)
                    for line in proc.lines
                ):
                    raise RuntimeError(f"requested VM was not confirmed in the server log: {expected}")
            time.sleep(2)
            yield ArmRun(ex, proc, work, env, arm, round_idx, ccall, direct)


def write_benchmark_results(
    output: Path, metadata: dict, records: list[dict], arms: list[str], *,
    metrics: tuple[str, ...] | list[str],
    columns: tuple[str, ...] | list[str],
    filename: str, csv_filename: str,
) -> None:
    write_results(output, metadata, records, arms, metrics=metrics, columns=columns,
                  filename=filename, csv_filename=csv_filename)
