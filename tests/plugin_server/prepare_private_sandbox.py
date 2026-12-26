#!/usr/bin/env python3
"""Create a fresh, fail-closed, explicitly initialized private DST sandbox.

Layout under --sandbox-root (must not already exist):
  game/     private game copy (no symlinks/hardlinks, private data/unsafedata, empty mods) + marker
  state/    empty private HOME/KLEI/TMP/persistent-root base + marker
  evidence/ private evidence/work/dist-unpacked copy + marker

No host Steam file (steam.pid, steamclient.so, ...) is read or copied.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path

SELF = Path(__file__).resolve().parent
TESTS_DIR = SELF.parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from isolation import (  # noqa: E402
    CLIENT_EXE_REL,
    SERVER_EXE_REL,
    IsolationError,
    _raw_abs_no_symlinks,
    init_private_evidence_marker,
    init_private_game_marker,
    init_private_state_marker,
    manifest_sha256,
    require_private_evidence,
    require_private_game,
    require_private_state,
    scan_tree_no_links,
    sha256_file,
)

SKIP_BIN64 = {
    "DontStarveInjector_client.log",
    "DontStarveInjector_server_caves.log",
    "DontStarveInjector_server_master.log",
    "FunctionRelocation.1.log",
    "FunctionRelocation.log",
    "Winmm.dll",
    "dst_crashreporter",
    "dontstarve",
}
SKIP_DATA_TOP = {"unsafedata"}


def _walk_error(error: OSError) -> None:
    raise IsolationError(
        f"copy walk error at {error.filename!r}: {error.strerror or error}"
    ) from error


def _copy_file(src: Path, dst: Path) -> None:
    if src.is_symlink():
        raise IsolationError(f"refusing symlink in source: {src}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    st = dst.lstat()
    if dst.is_symlink() or st.st_nlink != 1:
        raise IsolationError(f"copied file is not an independent file: {dst}")


def _copy_tree(src: Path, dst: Path, *, skip_top: set[str] | None = None) -> None:
    skip_top = skip_top or set()
    for dirpath, dirnames, filenames in os.walk(src, followlinks=False, onerror=_walk_error):
        base = Path(dirpath)
        rel_dir = base.relative_to(src)
        if rel_dir == Path("."):
            dirnames[:] = [name for name in sorted(dirnames) if name not in skip_top]
            filenames = sorted(filenames)
        else:
            dirnames.sort()
            filenames.sort()
        out_dir = dst / rel_dir
        out_dir.mkdir(parents=True, exist_ok=True)
        for name in dirnames:
            entry = base / name
            if entry.is_symlink():
                raise IsolationError(f"refusing symlink in source tree: {entry}")
        for name in filenames:
            entry = base / name
            if entry.is_symlink():
                raise IsolationError(f"refusing symlink in source tree: {entry}")
            _copy_file(entry, out_dir / name)


def _copy_dist(src: Path, dst: Path) -> None:
    src_checked = _raw_abs_no_symlinks(src, "dist source")
    if not src_checked.is_dir() or src_checked.is_symlink():
        raise IsolationError(f"dist source is not a real directory: {src_checked}")
    scan_tree_no_links(src_checked, "dist source")
    _copy_tree(src_checked, dst)
    scan_tree_no_links(dst, "copied dist")


def prepare(real_game: Path, dist_source: Path, sandbox_root: Path) -> dict:
    real_game = _raw_abs_no_symlinks(real_game, "real game dir")
    dist_source = _raw_abs_no_symlinks(dist_source, "dist source")
    sandbox = _raw_abs_no_symlinks(sandbox_root, "sandbox root")
    if not real_game.is_dir() or real_game.is_symlink():
        raise IsolationError(f"real game dir is not a real directory: {real_game}")
    if os.path.lexists(sandbox):
        raise IsolationError(f"sandbox root already exists; refusing to reuse/delete: {sandbox}")
    if (is_within_path(sandbox, real_game) or is_within_path(real_game, sandbox)
            or is_within_path(sandbox, dist_source) or is_within_path(dist_source, sandbox)):
        raise IsolationError(
            f"sandbox overlaps source paths: sandbox={sandbox} game={real_game} dist={dist_source}"
        )
    if sandbox.is_symlink():
        raise IsolationError(f"sandbox root is a symlink: {sandbox}")
    sandbox.mkdir(parents=True, exist_ok=False)
    game_root = sandbox / "game"
    state_root = sandbox / "state"
    evidence_root = sandbox / "evidence"
    try:
        for path in (
            game_root / "bin64" / "lib64",
            game_root / "data" / "unsafedata",
            game_root / "mods",
            state_root,
            evidence_root,
        ):
            path.mkdir(parents=True, exist_ok=True)

        for name in (
            "dontstarve_dedicated_server_nullrenderer_x64",
            "dontstarve_steam_x64",
            "steam_appid.txt",
        ):
            _copy_file(real_game / "bin64" / name, game_root / "bin64" / name)
        _copy_file(real_game / "version.txt", game_root / "version.txt")
        for entry in sorted((real_game / "bin64" / "lib64").iterdir(), key=lambda p: p.name):
            if entry.name in SKIP_BIN64 or entry.name == "libInjector.so":
                continue
            if entry.is_symlink():
                raise IsolationError(f"refusing symlink in real game lib64: {entry}")
            if entry.is_file():
                _copy_file(entry, game_root / "bin64" / "lib64" / entry.name)
            elif entry.is_dir():
                _copy_tree(entry, game_root / "bin64" / "lib64" / entry.name)

        _copy_tree(real_game / "data", game_root / "data", skip_top=SKIP_DATA_TOP)
        if list((game_root / "data" / "unsafedata").iterdir()):
            raise IsolationError("private data/unsafedata must start empty")
        scan_tree_no_links(game_root, "private game")
        scan_tree_no_links(state_root, "private state")
        init_private_state_marker(state_root)

        dist_dest = evidence_root / "dist-unpacked"
        _copy_dist(dist_source, dist_dest)
        lib_sha = sha256_file(dist_dest / "libInjector.so")
        preload = dist_dest / "bin64" / "linux" / "lib64" / "libInjector.so"
        if not preload.is_file() or preload.is_symlink():
            raise IsolationError(f"dist missing Linux preload stub: {preload}")
        preload_sha = sha256_file(preload)
        dist_count, dist_manifest = manifest_sha256(dist_dest)
        init_private_evidence_marker(
            evidence_root,
            dist_root=dist_dest,
            dist_libinjector_sha256=lib_sha,
            dist_preload_sha256=preload_sha,
            dist_manifest_sha256=dist_manifest,
        )
        scan_tree_no_links(evidence_root, "private evidence")

        server_sha = sha256_file(game_root / SERVER_EXE_REL)
        client_sha = sha256_file(game_root / CLIENT_EXE_REL)
        init_private_game_marker(
            game_root,
            source_real_game=real_game,
            server_exe_sha256=server_sha,
            client_exe_sha256=client_sha,
        )
        # Validate the freshly initialized trees and markers.
        require_private_game(game_root)
        require_private_state(state_root)
        require_private_evidence(evidence_root)
        return {
            "sandbox_root": str(sandbox),
            "game_dir": str(game_root),
            "state_root": str(state_root),
            "evidence_root": str(evidence_root),
            "dist_unpacked": str(dist_dest),
            "dist_files": dist_count,
            "dist_manifest_sha256": dist_manifest,
            "server_exe_sha256": server_sha,
            "client_exe_sha256": client_sha,
            "libInjector_sha256": lib_sha,
            "preload_sha256": preload_sha,
        }
    except BaseException:
        # The root did not exist before this call, so partial output is ours.
        try:
            shutil.rmtree(sandbox)
        except OSError:
            pass
        raise


def is_within_path(path: Path, root: Path) -> bool:
    p = os.path.realpath(str(path))
    r = os.path.realpath(str(root))
    return p == r or p.startswith(r + os.sep)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--real-game-dir", type=Path, required=True)
    ap.add_argument("--dist-source", type=Path, required=True)
    ap.add_argument("--sandbox-root", type=Path, required=True)
    args = ap.parse_args(argv)
    try:
        result = prepare(args.real_game_dir, args.dist_source, args.sandbox_root)
    except (IsolationError, OSError, ValueError) as exc:
        print(f"prepare_private_sandbox FAILED: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
