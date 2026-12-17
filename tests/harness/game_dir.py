"""Game install / binary discovery shared by harness tests.

Lookup order is CLI path, the configured environment, then platform defaults.
Client discovery prefers ``DST_GAME_DIR``; server discovery prefers ``GAME_DIR``.
Env values that are empty or ``OFF`` (root CMakeLists disables GAME_DIR on CI)
count as unset. No game is launched here.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import List, Optional, Union

# Dedicated-server binary names, in preference order.
SERVER_EXE_RELATIVE = (
    Path("bin64") / "dontstarve_dedicated_server_nullrenderer_x64.exe",
    Path("bin64") / "dontstarve_dedicated_server_nullrenderer_x64",
    Path("bin64") / "dontstarve_dedicated_server_nullrenderer_x64_1",
    # Contents/MacOS is the one canonical bundle spelling. Listing a "MacOs" variant too lets a
    # case-insensitive volume hand back a non-canonical string, which the injector then compares
    # against dyld's canonical module path and loses.
    #
    # The plain name comes first on purpose: after install_macos.sh it is a ~322 B launcher shim
    # that _MIN_REAL_EXE_BYTES rejects, so the real renderer still wins; but a Steam update
    # restores the plain name to a FRESH image and leaves our renamed _1 behind, and only this
    # order picks the fresh one instead of the stale one.
    Path("MacOS") / "dontstarve_dedicated_server_nullrenderer",
    Path("MacOS") / "dontstarve_dedicated_server_nullrenderer_1",
)

# Client binary names, in preference order. ``_1`` is the real ELF left behind
# by ``Mod/install_linux.sh``, which replaces the shipped name with an LD_PRELOAD
# wrapper script.
CLIENT_EXE_RELATIVE = (
    Path("bin64") / "dontstarve_steam_x64.exe",
    Path("bin64") / "dontstarve_steam_x64",
    Path("bin64") / "dontstarve_steam_x64_1",
    Path("bin64") / "dontstarve_steam.exe",
    # Same reasoning (and the same ordering) as the server entries above: plain first so a
    # Steam update's fresh image wins over the stale ``_1`` we left behind, while the shim that
    # install_macos.sh writes into the plain name is filtered out by size.
    Path("MacOS") / "dontstarve_steam",
    Path("MacOS") / "dontstarve_steam_1",
)

# Wrapper scripts under bin64 may be smaller; real renderer binaries are not.
_MIN_REAL_EXE_BYTES = 1_000_000


def repo_root() -> Path:
    return Path(os.environ.get("REPO_ROOT", Path(__file__).resolve().parents[2]))


def _env_game_dir(name: str) -> Optional[Path]:
    value = os.environ.get(name, "").strip()
    if not value or value.upper() == "OFF":
        return None
    return Path(value)


def default_game_dirs() -> List[Path]:
    return [
        Path(r"C:\Program Files (x86)\Steam\steamapps\common\Don't Starve Together"),
        Path(r"C:\Program Files\Steam\steamapps\common\Don't Starve Together"),
        Path.home() / ".steam/steam/steamapps/common/Don't Starve Together",
        Path("/root/server_dst"),
    ]


def find_server_exe(game_dir: Path) -> Optional[Path]:
    candidates = [game_dir / rel for rel in SERVER_EXE_RELATIVE]
    for candidate in candidates:
        if candidate.is_file() and candidate.stat().st_size > _MIN_REAL_EXE_BYTES:
            return candidate
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def find_client_exe(game_dir: Path) -> Optional[Path]:
    candidates = [game_dir / rel for rel in CLIENT_EXE_RELATIVE]
    for candidate in candidates:
        if candidate.is_file() and candidate.stat().st_size > _MIN_REAL_EXE_BYTES:
            return candidate
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def resolve_game_dir(
    cli: Optional[Union[Path, str]] = None, *, client: bool = False,
) -> Optional[Path]:
    if cli is not None:
        cli_path = Path(cli)
        if cli_path.is_dir():
            return cli_path
    env_names = ("DST_GAME_DIR", "GAME_DIR") if client else ("GAME_DIR", "DST_GAME_DIR")
    for name in env_names:
        env_path = _env_game_dir(name)
        if env_path is not None and env_path.is_dir():
            return env_path
    find_exe = find_client_exe if client else find_server_exe
    for default in default_game_dirs():
        if default.is_dir() and find_exe(default) is not None:
            return default
    return None


def mods_dir(game_dir: Path) -> Path:
    return game_dir / "mods"


def bin_dir(exe: Path) -> Path:
    return exe.parent
