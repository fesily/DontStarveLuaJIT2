#!/usr/bin/env python3
"""Fail-closed guards for explicitly initialized private test trees.

Every write/delete/launch path in the plugin_server live runners goes through
these helpers. A root is accepted only when it carries its own initialization
marker with the matching root realpath; path components are rejected if any is
a symlink or contains ``..``; private trees are audited for links and shared
inodes before deletion or launch.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Mapping

class IsolationError(RuntimeError):
    """Raised when a path or tree fails an isolation/safety invariant."""


GAME_MARKER = ".ds_luajit_private_game.json"
STATE_MARKER = ".ds_luajit_private_state.json"
EVIDENCE_MARKER = ".ds_luajit_private_evidence.json"
MARKER_SCHEMA = 1
_KIND_MARKERS = {
    "game": (GAME_MARKER, "ds_luajit_private_game"),
    "state": (STATE_MARKER, "ds_luajit_private_state"),
    "evidence": (EVIDENCE_MARKER, "ds_luajit_private_evidence"),
}
SERVER_EXE_REL = "bin64/dontstarve_dedicated_server_nullrenderer_x64"
CLIENT_EXE_REL = "bin64/dontstarve_steam_x64"
PRIVATE_MOD_FOLDER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _raw_abs_no_symlinks(path: Path | str, label: str) -> Path:
    if isinstance(path, Path):
        raw = str(path)
    else:
        raw = os.fspath(path)
    if not raw or "\0" in raw:
        raise IsolationError(f"{label}: empty or NUL path")
    raw_path = Path(raw)
    if ".." in raw_path.parts:
        raise IsolationError(f"{label}: refusing '..' path component: {raw!r}")
    abs_path = Path(os.path.abspath(raw))
    parts = abs_path.parts
    if not parts:
        raise IsolationError(f"{label}: cannot normalize empty path")
    cur = Path(parts[0])
    for part in parts[1:]:
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            break
        except OSError as exc:
            raise IsolationError(f"{label}: cannot lstat {cur}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise IsolationError(f"{label}: refusing symlink path component: {cur}")
    return abs_path


def is_within(path: Path | str, root: Path | str) -> bool:
    p = os.path.realpath(str(path))
    r = os.path.realpath(str(root))
    return p == r or p.startswith(r + os.sep)


def _walk_error(error: OSError) -> None:
    raise IsolationError(
        f"walk error at {error.filename!r}: {error.strerror or error}"
    ) from error


def scan_tree_no_links(path: Path | str, label: str) -> dict:
    """Fail-closed directory scan: no symlinks, no hardlinked regular files."""
    p = _raw_abs_no_symlinks(path, label)
    st = p.lstat()
    if not stat.S_ISDIR(st.st_mode):
        raise IsolationError(f"{label}: expected a real directory: {p}")
    entries = 0
    files = 0
    dirs = 0
    for dirpath, dirnames, filenames in os.walk(p, followlinks=False, onerror=_walk_error):
        dirnames.sort()
        filenames.sort()
        for name in dirnames + filenames:
            child = Path(dirpath) / name
            try:
                cst = child.lstat()
            except OSError as exc:
                raise IsolationError(f"{label}: lstat failed at {child}: {exc}") from exc
            if stat.S_ISLNK(cst.st_mode):
                raise IsolationError(f"{label}: symlink forbidden inside tree: {child}")
            if stat.S_ISDIR(cst.st_mode):
                dirs += 1
            elif stat.S_ISREG(cst.st_mode):
                if cst.st_nlink != 1:
                    raise IsolationError(
                        f"{label}: hardlink forbidden (nlink={cst.st_nlink}): {child}"
                    )
                files += 1
            else:
                raise IsolationError(f"{label}: special file forbidden: {child}")
            entries += 1
    return {"entries": entries, "files": files, "dirs": dirs}


def _read_marker(root: Path, kind: str) -> dict:
    marker_name, marker_kind = _KIND_MARKERS[kind]
    marker_path = root / marker_name
    checked = _raw_abs_no_symlinks(marker_path, f"{kind} marker")
    if checked != marker_path:
        raise IsolationError(f"{kind} marker path normalized unexpectedly: {marker_path}")
    if not marker_path.exists():
        raise IsolationError(f"{kind} root lacks explicit initialization marker: {marker_path}")
    st = marker_path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise IsolationError(f"{kind} marker must be a regular single-link file: {marker_path}")
    try:
        data = json.loads(marker_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise IsolationError(f"{kind} marker unreadable/corrupt {marker_path}: {exc}") from exc
    if not isinstance(data, dict):
        raise IsolationError(f"{kind} marker is not a JSON object: {marker_path}")
    if data.get("schema") != MARKER_SCHEMA or data.get("kind") != marker_kind:
        raise IsolationError(f"{kind} marker schema/kind mismatch: {marker_path}")
    if data.get("root") != str(root):
        raise IsolationError(
            f"{kind} marker root mismatch: marker={data.get('root')!r} actual={str(root)!r}"
        )
    return data


def require_root(path: Path | str, kind: str) -> tuple[Path, dict]:
    if kind not in _KIND_MARKERS:
        raise IsolationError(f"unknown private root kind: {kind}")
    root = _raw_abs_no_symlinks(path, f"{kind}_root")
    if not root.is_dir():
        raise IsolationError(f"{kind} root is not a real directory: {root}")
    return root, _read_marker(root, kind)


def require_private_game(path: Path | str) -> tuple[Path, dict]:
    root, marker = require_root(path, "game")
    source = marker.get("source_real_game")
    if not isinstance(source, str) or not source:
        raise IsolationError("game marker lacks source_real_game")
    source_path = Path(os.path.abspath(source))
    if (os.path.realpath(root) == os.path.realpath(source_path)
            or is_within(root, source_path) or is_within(source_path, root)):
        raise IsolationError(
            f"private game overlaps its source real game: {root} vs {source_path}"
        )
    hashes = marker.get("exe_sha256")
    if not isinstance(hashes, dict):
        raise IsolationError("game marker lacks exe_sha256")
    for rel, key in ((SERVER_EXE_REL, "server"), (CLIENT_EXE_REL, "client")):
        exe = root / rel
        exe_checked = _raw_abs_no_symlinks(exe, f"game {key} exe")
        if exe_checked != exe:
            raise IsolationError(f"game {key} exe path normalized unexpectedly: {exe}")
        if not exe.is_file() or exe.is_symlink():
            raise IsolationError(f"game {key} exe missing or symlink: {exe}")
        expected = hashes.get(key)
        if not isinstance(expected, str) or sha256_file(exe) != expected:
            raise IsolationError(f"game {key} exe hash mismatch: {exe}")
    for rel in ("data/unsafedata", "mods"):
        sub = root / rel
        sub_checked = _raw_abs_no_symlinks(sub, f"game {rel}")
        if sub_checked != sub:
            raise IsolationError(f"game {rel} path normalized unexpectedly: {sub}")
        if not sub.is_dir() or sub.is_symlink():
            raise IsolationError(f"game {rel} missing or symlink: {sub}")
    return root, marker


def require_private_state(path: Path | str) -> tuple[Path, dict]:
    return require_root(path, "state")


def require_private_evidence(path: Path | str) -> tuple[Path, dict]:
    root, marker = require_root(path, "evidence")
    dist_root = marker.get("dist_root")
    if not isinstance(dist_root, str) or not dist_root:
        raise IsolationError("evidence marker lacks dist_root")
    dist = _raw_abs_no_symlinks(dist_root, "evidence dist_root")
    if dist != Path(dist_root):
        raise IsolationError(f"evidence dist_root normalized unexpectedly: {dist_root}")
    if not is_within(dist, root) or dist == root:
        raise IsolationError(f"evidence dist_root escapes evidence root: {dist}")
    if not dist.is_dir() or dist.is_symlink():
        raise IsolationError(f"evidence dist_root missing or symlink: {dist}")
    for key in ("dist_libInjector_sha256", "dist_preload_sha256", "dist_manifest_sha256"):
        if not isinstance(marker.get(key), str) or not marker[key]:
            raise IsolationError(f"evidence marker lacks {key}")
    return root, marker


def require_sandbox_roots(
    game_path: Path | str,
    evidence_path: Path | str,
    state_path: Path | str | None = None,
) -> dict:
    game, game_marker = require_private_game(game_path)
    evidence, evidence_marker = require_private_evidence(evidence_path)
    roots: list[tuple[str, Path]] = [("game", game), ("evidence", evidence)]
    markers = {"game": game_marker, "evidence": evidence_marker}
    state = None
    if state_path is not None:
        state, state_marker = require_private_state(state_path)
        roots.append(("state", state))
        markers["state"] = state_marker
    for index, (label_a, path_a) in enumerate(roots):
        for label_b, path_b in roots[index + 1:]:
            if is_within(path_a, path_b) or is_within(path_b, path_a):
                raise IsolationError(
                    f"private roots overlap: {label_a}={path_a} and {label_b}={path_b}"
                )
    repo = Path(__file__).resolve().parents[2]
    for label, path in roots:
        if is_within(path, repo) or is_within(repo, path):
            raise IsolationError(f"private root {label} overlaps repository: {path} vs {repo}")
    source = Path(os.path.abspath(game_marker["source_real_game"]))
    for label, path in roots:
        if is_within(path, source) or is_within(source, path):
            raise IsolationError(
                f"private root {label} overlaps real game source: {path} vs {source}"
            )
    result = {
        "game": game,
        "evidence": evidence,
        "state": state,
        "markers": markers,
    }
    return result


def require_under(
    path: Path | str,
    root: Path | str,
    label: str,
    *,
    allow_root: bool = False,
    must_exist: str | None = None,
) -> Path:
    p = _raw_abs_no_symlinks(path, label)
    r = _raw_abs_no_symlinks(root, f"{label} root")
    if not is_within(p, r):
        raise IsolationError(f"{label} escapes private root {r}: {p}")
    if not allow_root and p == r:
        raise IsolationError(f"{label} must not equal private root: {p}")
    if must_exist == "dir":
        if not p.is_dir():
            raise IsolationError(f"{label} missing real directory: {p}")
    elif must_exist == "file":
        if not p.is_file():
            raise IsolationError(f"{label} missing regular file: {p}")
    return p


def ensure_dir_no_symlinks(path: Path | str, root: Path | str, label: str = "directory") -> Path:
    p = require_under(path, root, label)
    r = _raw_abs_no_symlinks(root, "root")
    rel = p.relative_to(r)
    cur = r
    for part in rel.parts:
        cur = cur / part
        try:
            st = cur.lstat()
        except FileNotFoundError:
            try:
                cur.mkdir()
            except FileExistsError:
                pass
            st = cur.lstat()
        except OSError as exc:
            raise IsolationError(f"{label}: cannot lstat {cur}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise IsolationError(f"{label}: symlink path component forbidden: {cur}")
        if not stat.S_ISDIR(st.st_mode):
            raise IsolationError(f"{label}: not a directory: {cur}")
    return p


def remove_tree_no_links(path: Path | str, root: Path | str, label: str) -> bool:
    p = require_under(path, root, label)
    if not os.path.lexists(p):
        return False
    st = p.lstat()
    if stat.S_ISLNK(st.st_mode):
        raise IsolationError(f"{label}: refusing symlink delete target: {p}")
    if not stat.S_ISDIR(st.st_mode):
        raise IsolationError(f"{label}: delete target is not a directory: {p}")
    scan_tree_no_links(p, label)
    shutil.rmtree(p)
    if os.path.lexists(p):
        raise IsolationError(f"{label}: directory survived removal: {p}")
    return True


def safe_reset_dir(path: Path | str, root: Path | str, root_kind: str, label: str) -> Path:
    r, _ = require_root(root, root_kind)
    p = require_under(path, r, label)
    if os.path.lexists(p):
        remove_tree_no_links(p, r, label)
    return ensure_dir_no_symlinks(p, r, label)


def safe_clear_unsafedata(game_dir: Path | str) -> Path:
    game, _ = require_private_game(game_dir)
    unsafed = require_under(game / "data" / "unsafedata", game, "data/unsafedata")
    st = unsafed.lstat()
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise IsolationError(f"data/unsafedata missing or not a directory: {unsafed}")
    # Fail closed over the whole subtree before deleting anything.
    scan_tree_no_links(unsafed, "data/unsafedata")
    for entry in list(unsafed.iterdir()):
        est = entry.lstat()
        if stat.S_ISLNK(est.st_mode):
            raise IsolationError(f"unsafedata symlink forbidden: {entry}")
        if stat.S_ISDIR(est.st_mode):
            remove_tree_no_links(entry, game, "data/unsafedata")
        elif stat.S_ISREG(est.st_mode):
            if est.st_nlink != 1:
                raise IsolationError(f"unsafedata hardlink forbidden: {entry}")
            entry.unlink()
        else:
            raise IsolationError(f"unsafedata special entry forbidden: {entry}")
    if list(unsafed.iterdir()):
        raise IsolationError(f"data/unsafedata not empty after clear: {unsafed}")
    return unsafed


def safe_copy_tree_no_links(src: Path | str, dst: Path | str, evidence_root: Path | str,
                            label: str = "staged_dist") -> Path:
    ev, _ = require_private_evidence(evidence_root)
    source = _raw_abs_no_symlinks(src, f"{label} source")
    if not source.is_dir() or source.is_symlink():
        raise IsolationError(f"{label}: source is not a real directory: {source}")
    if not is_within(source, ev):
        raise IsolationError(f"{label}: source escapes evidence root: {source}")
    scan_tree_no_links(source, f"{label} source")
    target = require_under(dst, ev, label)
    if target == source or is_within(target, source) or is_within(source, target):
        raise IsolationError(f"{label}: source/destination overlap: {source} -> {target}")
    if os.path.lexists(target):
        remove_tree_no_links(target, ev, label)
    ensure_dir_no_symlinks(target, ev, label)
    try:
        shutil.copytree(
            source, target, symlinks=False, copy_function=shutil.copy2,
            dirs_exist_ok=True,
        )
    except OSError as exc:
        raise IsolationError(f"{label}: copy failed {source} -> {target}: {exc}") from exc
    scan_tree_no_links(target, label)
    return target


def _atomic_write_bytes(path: Path, root: Path, root_kind: str, label: str,
                        data: bytes) -> Path:
    require_root(root, root_kind)
    target = require_under(path, root, label)
    ensure_dir_no_symlinks(target.parent, root, f"{label} parent")
    if os.path.lexists(target):
        st = target.lstat()
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise IsolationError(f"{label}: refusing existing non-single-link target: {target}")
    fd, temp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(target.parent))
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(temp_path, target)
    finally:
        if os.path.lexists(temp_path):
            temp_path.unlink()
    st = target.lstat()
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise IsolationError(f"{label}: write produced unsafe target: {target}")
    return target


def safe_write_text(path: Path | str, root: Path | str, root_kind: str, text: str,
                    label: str = "write") -> Path:
    return _atomic_write_bytes(path, root, root_kind, label, text.encode("utf-8"))


def safe_copy_file(src: Path | str, dst: Path | str, root: Path | str, root_kind: str,
                   label: str = "copy") -> Path:
    require_root(root, root_kind)
    source = _raw_abs_no_symlinks(src, f"{label} source")
    if not source.is_file() or source.is_symlink():
        raise IsolationError(f"{label}: source is not a regular file: {source}")
    target = require_under(dst, root, label)
    ensure_dir_no_symlinks(target.parent, root, f"{label} parent")
    data = source.read_bytes()
    return _atomic_write_bytes(target, root, root_kind, label, data)


def safe_unlink(path: Path | str, root: Path | str, root_kind: str, label: str = "unlink") -> bool:
    require_root(root, root_kind)
    target = require_under(path, root, label)
    if not os.path.lexists(target):
        return False
    st = target.lstat()
    if stat.S_ISLNK(st.st_mode):
        raise IsolationError(f"{label}: refusing to unlink symlink: {target}")
    if not stat.S_ISREG(st.st_mode):
        raise IsolationError(f"{label}: unlink target is not a regular file: {target}")
    if st.st_nlink != 1:
        raise IsolationError(f"{label}: refusing hardlinked file: {target}")
    target.unlink()
    return True


def safe_mkdir(path: Path | str, root: Path | str, root_kind: str, label: str = "mkdir") -> Path:
    require_root(root, root_kind)
    return ensure_dir_no_symlinks(path, root, label)


@contextmanager
def stage_private_mod(
    game_dir: Path | str,
    src: Path | str,
    folder: str,
    *,
    files: tuple[str, ...] | None = None,
) -> Iterator[Path]:
    """Stage one fixture mod with pre/post link validation and cleanup proof."""
    game, _ = require_private_game(game_dir)
    if not isinstance(folder, str) or not PRIVATE_MOD_FOLDER.match(folder) or folder in (".", ".."):
        raise IsolationError(f"invalid private mod folder name: {folder!r}")
    mods = require_under(game / "mods", game, "game/mods", must_exist="dir")
    destination = require_under(mods / folder, mods, "mod destination")
    if os.path.lexists(destination):
        raise IsolationError(f"refusing stale staged mod path: {destination}")
    # Lazy import keeps isolation helpers usable from standalone safety tests.
    from harness.mods import injected_mod  # noqa: PLC0415

    staged: Path | None = None
    try:
        with injected_mod(game, src, folder, files=files) as staged_path:
            staged = staged_path
            scan_tree_no_links(staged, "staged mod")
            yield staged
    finally:
        if staged is not None and os.path.lexists(staged):
            raise IsolationError(f"staged mod was not cleaned up: {staged}")
        if not mods.is_dir() or mods.is_symlink():
            raise IsolationError(f"game mods dir changed while staging: {mods}")


def init_marker(root: Path, kind: str, extra: Mapping[str, object]) -> Path:
    marker_name, marker_kind = _KIND_MARKERS[kind]
    root_checked = _raw_abs_no_symlinks(root, f"{kind}_root")
    if not root_checked.is_dir() or root_checked.is_symlink():
        raise IsolationError(f"{kind} root must be a fresh real directory: {root_checked}")
    marker_path = root_checked / marker_name
    if os.path.lexists(marker_path):
        raise IsolationError(f"{kind} marker already exists: {marker_path}")
    data = {
        "schema": MARKER_SCHEMA,
        "kind": marker_kind,
        "root": str(root_checked),
        "created_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
    data.update(extra)
    marker_path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    st = marker_path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise IsolationError(f"marker write produced unsafe file: {marker_path}")
    return marker_path


def init_private_game_marker(game_root: Path, *, source_real_game: Path,
                             server_exe_sha256: str, client_exe_sha256: str) -> Path:
    return init_marker(game_root, "game", {
        "source_real_game": str(Path(os.path.abspath(source_real_game))),
        "exe_sha256": {"server": server_exe_sha256, "client": client_exe_sha256},
    })


def init_private_state_marker(state_root: Path) -> Path:
    return init_marker(state_root, "state", {"purpose": "isolated_home_klei_tmp_persist"})


def init_private_evidence_marker(evidence_root: Path, *, dist_root: Path,
                                 dist_libinjector_sha256: str,
                                 dist_preload_sha256: str,
                                 dist_manifest_sha256: str) -> Path:
    return init_marker(evidence_root, "evidence", {
        "dist_root": str(dist_root),
        "dist_libInjector_sha256": dist_libinjector_sha256,
        "dist_preload_sha256": dist_preload_sha256,
        "dist_manifest_sha256": dist_manifest_sha256,
    })


def manifest_sha256(root: Path) -> tuple[int, str]:
    digest = hashlib.sha256()
    count = 0
    for path in sorted(root.rglob("*")):
        st = path.lstat()
        if stat.S_ISLNK(st.st_mode):
            raise IsolationError(f"manifest source contains symlink: {path}")
        if not stat.S_ISREG(st.st_mode):
            continue
        count += 1
        digest.update(str(path.relative_to(root)).replace(os.sep, "/").encode("utf-8"))
        digest.update(b"\0")
        digest.update(sha256_file(path).encode("ascii"))
        digest.update(b"\n")
    return count, digest.hexdigest()
