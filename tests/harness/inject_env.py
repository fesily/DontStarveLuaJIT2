"""Inject environment + shell staging, extracted from L-G / L-C.

``build_inject_env`` mirrors ``tests/plugin_server/run_dedicated_sim_pause.py``
(``build_inject_env``) with ``ROOT`` = :func:`harness.game_dir.repo_root`.
With ``stage_inject_shell`` the real Injector stays mod-local, and the game
bin64 only receives the thin shell (``Winmm.dll`` / POSIX stub). A shell already present in
game bin64 is refreshed when its content differs from the package one (hash
compare), because a stale shell must not serve its data to a newer real module.

Real-Injector discovery matches the runtime resolution order
(``DS_LUAJIT_INJECTOR`` → ``DS_LUAJIT_INJECTOR_DIR`` → mod root).
"""

from __future__ import annotations

import hashlib
import os
import shutil
import sys
from contextlib import ExitStack
from pathlib import Path
from typing import List, Optional

from harness.game_dir import repo_root
from harness.resources import temporary_path


def _first_existing(paths: List[Path]) -> Optional[Path]:
    for path in paths:
        if path.exists():
            return path
    return None


def _env_path(name: str) -> Optional[Path]:
    value = os.environ.get(name, "").strip()
    return Path(value) if value else None


def _file_digest(path: Path) -> Optional[str]:
    """sha256 of ``path``, or None when it cannot be read."""
    try:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def _copy_if_different(
    src: Path, dst: Path, *, restore: Optional[ExitStack] = None
) -> bool:
    """Copy ``src`` over ``dst`` unless both exist with identical content.

    Existence is not enough for a shell: a game-dir copy left by an older run is
    stale even though the file is there, and a stale POSIX shell now corrupts the
    real module through shared ``STB_GNU_UNIQUE`` data instead of failing loudly.
    Returns True when a copy happened.
    """
    if dst.exists():
        src_digest = _file_digest(src)
        if src_digest is not None and src_digest == _file_digest(dst):
            return False
    if restore is not None:
        restore.enter_context(temporary_path(dst if dst.parent.exists() else dst.parent))
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    return True


def _real_injector(game_dir: Path) -> Optional[Path]:
    """Real Injector module: env override, then the mod root (current layout)."""
    if sys.platform.startswith("win"):
        names = ["Injector.dll"]
    elif sys.platform.startswith("linux"):
        names = ["libInjector.so"]
    elif sys.platform == "darwin":
        names = ["libInjector.dylib"]
    else:
        return None

    root = repo_root()
    candidates: List[Path] = []
    override = _env_path("DS_LUAJIT_INJECTOR")
    if override is not None:
        candidates.append(override)
    override_dir = _env_path("DS_LUAJIT_INJECTOR_DIR")
    if override_dir is not None:
        candidates.extend(override_dir / name for name in names)
    candidates.extend(root / "Mod" / name for name in names)
    return _first_existing(candidates)


def build_inject_env(game_dir: Path, extra: Optional[dict] = None) -> dict:
    """Best-effort inject env for mod-local Injector bootstrap."""
    root = repo_root()
    env: dict = {}

    if sys.platform.startswith("linux"):
        real = _real_injector(game_dir)
        # Prefer package/build stub paths, then installed game stub.
        stub = _first_existing(
            [
                root / "Mod" / "bin64" / "linux" / "lib64" / "libInjector.so",
                root / "Mod" / "bin64" / "linux" / "stub" / "libInjector.so",
                root / "Mod" / "bin64" / "linux" / "shell" / "libInjector.so",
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
            print(f"[harness] DS_LUAJIT_INJECTOR={real}")

        preload = stub if stub is not None else real
        if preload is not None:
            env["LD_PRELOAD"] = str(preload)
            lib_dir = str(preload.parent)
            env["LD_LIBRARY_PATH"] = lib_dir + os.pathsep + env.get("LD_LIBRARY_PATH", "")
            kind = "stub" if stub is not None else "real fallback"
            print(f"[harness] LD_PRELOAD={preload} ({kind})")
        else:
            print("[harness] WARN: libInjector.so not found; inject may be missing")
    elif sys.platform == "darwin":
        real = _real_injector(game_dir)
        stub = _first_existing(
            [
                root / "Mod" / "bin64" / "osx" / "shell" / "libInjector.dylib",
                root / "Mod" / "bin64" / "osx" / "stub" / "libInjector.dylib",
                game_dir / "bin64" / "libInjector.dylib",
            ]
        )
        if real is not None:
            env["DS_LUAJIT_INJECTOR"] = str(real)
            print(f"[harness] DS_LUAJIT_INJECTOR={real}")
        insert = stub if stub is not None else real
        if insert is not None:
            env["DYLD_INSERT_LIBRARIES"] = str(insert)
            print(f"[harness] DYLD_INSERT_LIBRARIES={insert}")
        else:
            print("[harness] WARN: libInjector.dylib not found; inject may be missing")
    else:
        # Windows: Winmm shell must already be in game bin64; real Injector is mod-local.
        winmm = game_dir / "bin64" / "Winmm.dll"
        winmm_alt = game_dir / "bin64" / "winmm.dll"
        if not winmm.exists() and not winmm_alt.exists():
            print("[harness] WARN: Winmm.dll missing in game bin64; inject shell may be absent")
        real = _real_injector(game_dir)
        if real is not None:
            env["DS_LUAJIT_INJECTOR"] = str(real)
            print(f"[harness] DS_LUAJIT_INJECTOR={real}")
        else:
            print("[harness] WARN: Injector.dll not found at the mod root; inject may be missing")

    if extra:
        env.update(extra)
        for key, value in extra.items():
            print(f"[harness] inject env {key}={value}")
    return env


def _remove_stale(path: Path, restore: Optional[ExitStack]) -> None:
    try:
        if restore is None:
            path.unlink()
        else:
            restore.enter_context(temporary_path(path))
        print(f"[harness] removed stale game-dir {path.name} -> {path}")
    except OSError as exc:
        print(f"[harness] WARN: could not remove stale {path}: {exc}")


def stage_inject_shell(game_dir: Path, *, restore: Optional[ExitStack] = None) -> bool:
    """Stage the inject shell into game bin64; keep the real Injector mod-local.

    Returns False when neither the real Injector nor the platform stub exists —
    the game is present but injection cannot work, which is a test failure (not
    a skip).

    An optional exit stack restores any changed shell or stale module.
    """
    root = repo_root()
    bin64 = game_dir / "bin64"

    if sys.platform.startswith("win"):
        winmm = bin64 / "Winmm.dll"
        winmm_alt = bin64 / "winmm.dll"
        mod_winmm = _first_existing(
            [
                root / "Mod" / "bin64" / "windows" / "Winmm.dll",
                root / "Mod" / "bin64" / "windows" / "winmm.dll",
            ]
        )
        if mod_winmm is not None:
            target = winmm if winmm.exists() else (winmm_alt if winmm_alt.exists() else winmm)
            existed = target.exists()
            if _copy_if_different(mod_winmm, target, restore=restore):
                action = "refreshed" if existed else "installed"
                print(f"[harness] {action} Winmm.dll shell -> {target}")
        elif not winmm.exists() and not winmm_alt.exists():
            print(f"[harness] Winmm shell missing under {bin64} and Mod package")
            return False

        real = _real_injector(game_dir)
        if real is None:
            print("[harness] Injector.dll missing at the mod root")
            return False

        # Drop stale game-dir real Injector so Winmm + DS_LUAJIT_INJECTOR is the path.
        stale = bin64 / "Injector.dll"
        if stale.exists() and real.resolve() != stale.resolve():
            _remove_stale(stale, restore)
        return True

    if sys.platform.startswith("linux"):
        stub_dst = bin64 / "lib64" / "libInjector.so"
        real = _real_injector(game_dir)
        stub_src = _first_existing(
            [
                root / "Mod" / "bin64" / "linux" / "lib64" / "libInjector.so",
                root / "Mod" / "bin64" / "linux" / "stub" / "libInjector.so",
                root / "Mod" / "bin64" / "linux" / "shell" / "libInjector.so",
            ]
        )
        if stub_src is not None:
            existed = stub_dst.exists()
            if _copy_if_different(stub_src, stub_dst, restore=restore):
                action = "refreshed" if existed else "installed"
                print(f"[harness] {action} POSIX stub shell -> {stub_dst}")

        if real is None and not stub_dst.exists():
            print("[harness] libInjector real/stub missing under Mod package and game bin64")
            return False

        # Remove stale real module at game bin64 root (keep lib64 stub).
        stale = bin64 / "libInjector.so"
        if stale.exists() and (real is None or real.resolve() != stale.resolve()):
            _remove_stale(stale, restore)
        return True

    if sys.platform == "darwin":
        real = _real_injector(game_dir)
        stub = _first_existing(
            [
                root / "Mod" / "bin64" / "osx" / "shell" / "libInjector.dylib",
                root / "Mod" / "bin64" / "osx" / "stub" / "libInjector.dylib",
                bin64 / "libInjector.dylib",
            ]
        )
        if real is None and stub is None:
            print("[harness] libInjector.dylib missing under Mod package and game bin64")
            return False
        return True

    print(f"[harness] unsupported platform for stage_inject_shell: {sys.platform}")
    return False
