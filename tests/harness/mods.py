"""Inject a mod tree into the game's ``mods/<folder>`` and clean it up."""

from __future__ import annotations

import shutil
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from harness.resources import temporary_path

_COPY_IGNORE = shutil.ignore_patterns("__pycache__", "*.pyc")


@contextmanager
def injected_mod(
    game_dir: Path, src: Path, folder_name: str, *, files: tuple[str, ...] | None = None,
) -> Iterator[Path]:
    """Copy a fixture to ``game_dir/mods/<folder>`` and restore it on exit."""
    dest = game_dir / "mods" / folder_name
    dest.parent.mkdir(parents=True, exist_ok=True)
    with temporary_path(dest):
        if files is None:
            shutil.copytree(src, dest, ignore=_COPY_IGNORE)
        else:
            dest.mkdir()
            for name in files:
                shutil.copy2(src / name, dest / name)
        yield dest
