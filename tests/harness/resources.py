"""Restore fixture paths after a test has temporarily replaced them."""

import shutil
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator


@contextmanager
def temporary_path(path: Path) -> Iterator[None]:
    """Make a path available for a fixture, preserving any previous entry."""
    backup = None
    if path.exists() or path.is_symlink():
        backup_dir = Path(tempfile.mkdtemp(prefix=".ds_harness_", dir=path.parent))
        backup = backup_dir / path.name
        try:
            path.rename(backup)
        except OSError:
            backup_dir.rmdir()
            raise
    try:
        yield
    finally:
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
        else:
            path.unlink(missing_ok=True)
        if backup is not None:
            backup.rename(path)
            backup.parent.rmdir()
