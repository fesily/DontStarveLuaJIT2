"""Offline cluster config for harness runs.

Writes an own ``-persistent_storage_root`` tree so tests never touch the user's
``Documents/Klei`` (Windows) / ``~/.klei`` (Linux) clusters. ``shard_enabled``
stays false and no ``master_ip`` is set, so a single Master shard boots without
gateway/shard-master lookups.

No ``modoverrides.lua`` / ``dedicated_server_mods_setup.lua``: mod enabling is
env-only (``force_enable_mods``) so an injector/force-enable failure cannot be
masked by a config file.
"""

from __future__ import annotations

import shutil
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

DEFAULT_CLUSTER = "DsHarnessThrow"
DEFAULT_SHARD = "Master"
DEFAULT_SERVER_PORT = 11998

_CLUSTER_INI = """[GAMEPLAY]
game_mode = survival
max_players = 1
pvp = false
pause_when_empty = {pause_when_empty}
vote_enabled = false

[NETWORK]
cluster_intention = cooperative
cluster_name = {cluster}
cluster_description = harness
cluster_password =
offline_server = true
tick_rate = 15

[MISC]
max_snapshots = 2
console_enabled = true

[SHARD]
shard_enabled = false
"""

_SERVER_INI = """[SHARD]
is_master = true
name = {shard}

[NETWORK]
server_port = {server_port}

[ACCOUNT]
encode_user_path = true
"""


def write_offline_cluster(
    persist_root: Path,
    cluster: str = DEFAULT_CLUSTER,
    shard: str = DEFAULT_SHARD,
    server_port: int = DEFAULT_SERVER_PORT,
    *,
    pause_when_empty: bool = True,
) -> Path:
    """Create ``<root>/DoNotStarveTogether/<cluster>/<shard>/`` config files.

    Returns the ``server_log.txt`` path the dedicated server will write (the
    file itself may not exist yet).
    """
    shard_dir = persist_root / "DoNotStarveTogether" / cluster / shard
    shard_dir.mkdir(parents=True, exist_ok=True)
    (shard_dir.parent / "cluster.ini").write_text(
        _CLUSTER_INI.format(cluster=cluster, pause_when_empty=str(pause_when_empty).lower()),
        encoding="utf-8",
    )
    (shard_dir / "server.ini").write_text(
        _SERVER_INI.format(shard=shard, server_port=server_port), encoding="utf-8"
    )
    return shard_dir / "server_log.txt"


def _lua_literal(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        escaped = (value.replace("\\", "\\\\").replace('"', '\\"')
                   .replace("\n", "\\n").replace("\r", "\\r").replace("\0", "\\0"))
        return f'"{escaped}"'
    if isinstance(value, dict):
        rows = [f"[{_lua_literal(key)}]={_lua_literal(item)}"
                for key, item in value.items()]
        return "{" + ",".join(rows) + "}"
    if isinstance(value, (list, tuple)):
        return "{" + ",".join(_lua_literal(item) for item in value) + "}"
    raise TypeError(f"unsupported Lua literal type: {type(value).__name__}")


def write_modoverrides(
    persist_root: Path, cluster: str, folders: tuple[str, ...] | list[str],
    *, options: dict[str, dict[str, object]] | None = None,
) -> Path:
    """Write ``modoverrides.lua`` enabling the given mod folders."""
    entries = []
    for folder in folders:
        settings = (options or {}).get(folder)
        if settings:
            entries.append(
                f'["{folder}"]={{enabled=true,'
                f"configuration_options={_lua_literal(settings)}}}"
            )
        else:
            entries.append(f'["{folder}"]={{enabled=true}}')
    path = persist_root / "DoNotStarveTogether" / cluster / "modoverrides.lua"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"return {{{','.join(entries)}}}\n", encoding="utf-8")
    return path


_CLIENT_INDEX_FILES = ("boot_modindex", "boot_modindex_dev", "modindex", "modindex_dev")


def _client_save_dirs() -> list[Path]:
    import os

    root = os.environ.get("KLEI_ROOT")
    if root:
        base = Path(root)
    elif os.name == "nt":
        base = Path.home() / "Documents" / "Klei" / "DoNotStarveTogether"
    else:
        base = Path.home() / ".klei" / "DoNotStarveTogether"
    if not base.exists():
        return []
    return list(base.glob("*/client_save"))


@contextmanager
def client_mod_index_reset() -> Iterator[None]:
    """Run the client with a fresh mod index and restore the user's afterwards.

    The index persists ``disabled_bad`` for any fixture that once errored, and
    the injector deliberately refuses to force-enable bad mods; a stale cache
    built while a fixture folder was mid-restage also hides the folder. The
    client therefore starts with no index and force-enables the fixtures.
    """
    backups: list[tuple[Path, Path]] = []
    for save_dir in _client_save_dirs():
        for name in _CLIENT_INDEX_FILES:
            path = save_dir / name
            if not path.exists():
                continue
            backup = path.with_name(path.name + ".harness-bak")
            shutil.copy2(path, backup)
            backups.append((path, backup))
            path.unlink(missing_ok=True)
    try:
        yield
    finally:
        for path, backup in backups:
            try:
                backup.replace(path)
            except OSError:
                backup.unlink(missing_ok=True)


def enable_mod_in_shard(shard_log: Path, folder: str) -> Path:
    """Enable one fixture mod without the injector's force_enable_mods path."""
    # The engine resolves ../modoverrides.lua against the shard's save/ directory.
    path = shard_log.parent / "modoverrides.lua"
    path.write_text(f'return {{ ["{folder}"] = {{ enabled = true }} }}\n', encoding="utf-8")
    return path


def remove_persist_tree(persist_root: Path, attempts: int = 5, delay: float = 0.3) -> bool:
    """Delete an isolated persist tree, retrying to outlive handle release.

    A game process that is killed by a fault can still hold its log/minidump
    handles for a moment, which makes a single ``rmtree`` fail halfway. Returns
    False (and prints the path) when the tree survives every attempt.
    """
    for _ in range(attempts):
        shutil.rmtree(persist_root, ignore_errors=True)
        if not persist_root.exists():
            return True
        time.sleep(delay)
    print(f"[harness] WARN: persist tree still present: {persist_root}")
    return False
