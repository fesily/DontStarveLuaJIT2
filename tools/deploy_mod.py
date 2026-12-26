#!/usr/bin/env python3
"""Deploy the built mod package into the game's mod directory (local dev install).

The dev tree used to be reachable from the game through a junction
(`<steamapps>\\workshop\\content\\322330\\3444078585` -> repo `Mod/`). Workshop
content is rewritten by Steam and rides the `<name>.pkg` layout
(`tools/pack_payload.py`), so a junction lets packaging mutate the source tree
and lets the runtime materializer revert the developer's freshly built modules.
This tool copies instead: one-way, per file, no link.

Target selection (same rule as `install.ps1`):
  1. `--target` when given;
  2. the Workshop item folder `<steamapps>\\workshop\\content\\<app>\\<item>` when
     that library already holds the item;
  3. otherwise `<game>\\mods\\<mod-folder>` (default `DontStarveLuaJit2`).

Packaged trees: when the destination already carries `<name>.dll.pkg` twins
(`src/DontStarveInjector/core/PackagedModule.hpp`), every deployed module is
also written to its published twin (`pack_payload.published_name`). Without that,
the twin's older PE build stamp wins at boot (`materialize` overwrites the
canonical file) and a deployed module with no twin is deleted as a stale
derivative (`prune_unpackaged_module`). Writing both keeps the dev copy live.

The injection shell (`bin64/windows/Winmm.dll`) and every dll staged beside it
(the app-local VC++ runtime, `bin64/windows/msvcp140*.dll`,
`vcruntime140*.dll`, `concrt140*.dll`, ...) are copied into `<game>\\bin64`,
exactly what `install.bat` does for a release package; `--no-shell` skips both.
The shell imports
MSVCP140/VCRUNTIME140/VCRUNTIME140_1 and the game's static WINMM import
resolves them at process init, so they must not come from System32.

Usage:
    python tools/deploy_mod.py                       # Mod/ -> workshop item / mods/
    python tools/deploy_mod.py --dry-run             # print the plan, copy nothing
    python tools/deploy_mod.py --target D:\\dst\\mods\\DontStarveLuaJit2 --no-shell
    cmake --install <build> --config RelWithDebInfo  # runs this after the install

Exit codes: 0 deployed / nothing to do, 1 environment or usage error.
"""
from __future__ import annotations

import argparse
import os
import shutil
import stat
import sys
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
REPO_ROOT = TOOLS.parent
sys.path.insert(0, str(TOOLS))

from pack_payload import published_name  # noqa: E402  (single publishing rule)

APP_ID = "322330"
WORKSHOP_ITEM = "3444078585"
SHELL_REL = Path("bin64/windows/Winmm.dll")

# Runtime/scaffolding leftovers that must never be copied into a live mod folder.
SKIP_DIR_NAMES = {".git", ".svn", "__pycache__", "update_pending"}
SKIP_SUFFIXES = {".lib", ".exp", ".ilk", ".obj", ".log", ".bak", ".orig", ".tmp", ".pyc"}
SKIP_NAMES = {"Thumbs.db", ".ds_plugin_update.lock", "test.log"}
SKIP_INFIXES = (".ds_materialize_tmp",)

# Old layouts: providers lived in <mod>/sdk and the Jolt backend lived in
# deps/. Co-located providers/private deps are the only shipped layout now.
# Only these explicitly owned retired filenames are ever pruned; unknown user
# files in those directories are preserved.
_LEGACY_SDK_STEMS = (
    "core_vm",
    "fps_render",
    "network_rpc",
    "network_sim",
    "network_stats",
    "network_tick",
    "sim_lagcomp",
    "physics_jolt",
)
_MODULE_SUFFIXES = (".dll", ".so", ".dylib")
OWNED_LEGACY_SDK_NAMES = frozenset(
    f"sdk_{stem}{suffix}{twin}".lower()
    for stem in _LEGACY_SDK_STEMS
    for suffix in _MODULE_SUFFIXES
    for twin in ("", ".pkg")
)
LEGACY_PRIVATE_DEP_NAMES = frozenset(
    f"{stem}{suffix}{twin}".lower()
    for stem in ("dj_backend", "libdj_backend", "Jolt", "libJolt")
    for suffix in _MODULE_SUFFIXES
    for twin in ("", ".pkg")
)


def _is_reparse_or_symlink(path: Path) -> bool:
    """True for a symlink or Windows junction/reparse point (never follow it)."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    if attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0):
        return True
    isjunction = getattr(os.path, "isjunction", None)
    if isjunction is not None:
        try:
            if isjunction(path):
                return True
        except OSError:
            pass
    return False


def _require_real_dir(path: Path, what: str) -> None:
    if _is_reparse_or_symlink(path):
        raise RuntimeError("%s is a symbolic link or reparse point: %s" % (what, path))


def _reject_linked_components(dst: Path, target_root: Path) -> None:
    """Reject a destination whose existing path components include a link."""
    try:
        rel = dst.relative_to(target_root)
    except ValueError as exc:
        raise RuntimeError("destination escapes target root: %s" % dst) from exc
    if _is_reparse_or_symlink(target_root):
        raise RuntimeError("target root is a symbolic link or reparse point: %s" % target_root)
    current = target_root
    for part in rel.parts:
        current = current / part
        if _is_reparse_or_symlink(current):
            raise RuntimeError(
                "refusing to follow symbolic link or reparse point: %s" % current
            )


def platform_module_suffix() -> str:
    """Module suffix the current platform's runtime maps (PackagedModule.hpp)."""
    if sys.platform.startswith("win"):
        return ".dll"
    if sys.platform == "darwin":
        return ".dylib"
    return ".so"


def _has_module_suffix(name: str, module_suffix: str) -> bool:
    return name.endswith(module_suffix) or (module_suffix == ".dylib" and name.endswith(".so"))


def _is_twin(name: str, module_suffix: str) -> bool:
    if not name.endswith(".pkg"):
        return False
    stem = name[: -len(".pkg")]
    return _has_module_suffix(stem, module_suffix)


def _deploy_twin_rel(rel: Path, module_suffix: str) -> Path:
    """Published twin a deployed module is written to (`rel` when it has none).

    Covers both the Windows published rule (`<name>.dll` -> `<name>.dll.pkg` in
    `pack_payload.published_name`) and the platform twin the runtime materializer
    maps (`libdj_backend.so` -> `libdj_backend.so.pkg` on Linux, `*.so.pkg` /
    `*.dylib.pkg` on macOS).
    """
    pub = published_name(rel)
    if pub != rel:
        return pub
    if (
        (len(rel.parts) == 1 or rel.parts[0] in ("deps", "plugins"))
        and _has_module_suffix(rel.name, module_suffix)
    ):
        return rel.with_name(rel.name + ".pkg")
    return rel


def tree_is_packaged(root: Path, module_suffix: str) -> bool:
    """True when the tree ships any `<name><module suffix>.pkg` twin."""
    if not root.is_dir():
        return False
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d for d in dirnames if not _is_reparse_or_symlink(Path(dirpath, d))
        )
        for name in filenames:
            path = Path(dirpath, name)
            if _is_reparse_or_symlink(path):
                continue
            if _is_twin(name, module_suffix):
                return True
    return False


def cmake_game_dir() -> Path | None:
    """GAME_DIR as configured for the build (cmake/GameDir.cmake), if present."""
    cfg = REPO_ROOT / "cmake" / "GameDir.cmake"
    try:
        text = cfg.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in text.splitlines():
        line = line.strip()
        if line.lower().startswith("set(game_dir") and '"' in line:
            value = line[line.index('"') + 1 : line.rindex('"')]
            if value:
                return Path(value)
    return None


def detect_game_dir() -> Path | None:
    """Game root: GAME_DIR from the generated cmake include, then Steam discovery."""
    candidate = cmake_game_dir()
    if candidate and (candidate / "bin64").is_dir():
        return candidate
    try:
        from steam_env import detect_steam_root, find_game_by_appid, steam_library_paths
    except ImportError:
        return None
    root = detect_steam_root()
    if not root:
        return None
    game = find_game_by_appid(steam_library_paths(root), APP_ID)
    if game and (game / "bin64").is_dir():
        return game
    return None


def resolve_target(
    override: Path | None, game_dir: Path | None, mod_folder: str, item: str = WORKSHOP_ITEM
) -> tuple[Path | None, str]:
    """Return (target mod dir, reason)."""
    if override:
        return override, "override"
    steamapps = game_dir.parent.parent if game_dir else None
    if steamapps:
        workshop = steamapps / "workshop" / "content" / APP_ID / item
        if workshop.is_dir() or _is_reparse_or_symlink(workshop):
            return workshop, "workshop item"
    if game_dir:
        return game_dir / "mods" / mod_folder, "mods/<folder>"
    return None, "unresolved"


def _skip(rel: Path) -> bool:
    if any(part in SKIP_DIR_NAMES for part in rel.parts[:-1]):
        return True
    # Retired layouts never leave the source tree, even incrementally.
    if rel.parts and rel.parts[0] == "sdk":
        return True
    if (
        len(rel.parts) >= 2
        and rel.parts[0] == "deps"
        and rel.parts[1].lower() in LEGACY_PRIVATE_DEP_NAMES
    ):
        return True
    name = rel.name
    if name in SKIP_NAMES:
        return True
    if rel.suffix.lower() in SKIP_SUFFIXES:
        return True
    return any(infix in name for infix in SKIP_INFIXES)


def _payload(source: Path) -> list[Path]:
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(source):
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in SKIP_DIR_NAMES and not _is_reparse_or_symlink(Path(dirpath, d))
        )
        for name in sorted(filenames):
            path = Path(dirpath, name)
            if _is_reparse_or_symlink(path):
                continue
            rel = path.relative_to(source)
            if not _skip(rel):
                files.append(rel)
    return files


def _same_bytes(a: Path, b: Path) -> bool:
    try:
        if a.stat().st_size != b.stat().st_size:
            return False
        with a.open("rb") as fa, b.open("rb") as fb:
            while True:
                ba = fa.read(1 << 20)
                bb = fb.read(1 << 20)
                if ba != bb:
                    return False
                if not ba:
                    return True
    except OSError:
        return False


def _copy_if_changed(
    src: Path, dst: Path, *, target_root: Path | None = None
) -> bool:
    """Copy `src` over `dst` unless the bytes match; returns True when written."""

    def guard() -> None:
        if target_root is not None:
            _reject_linked_components(dst, target_root)
        elif _is_reparse_or_symlink(dst) or _is_reparse_or_symlink(dst.parent):
            raise RuntimeError(
                "refusing to follow symbolic link or reparse point: %s" % dst
            )

    guard()
    if dst.is_file() and _same_bytes(src, dst):
        return False
    dst.parent.mkdir(parents=True, exist_ok=True)
    guard()
    shutil.copy2(src, dst)
    return True


# Scaffolding inside plugins/ that the runtime builds for itself; a copy-only deploy
# must not resurrect a previous build's copy of it.
PLUGIN_DIR_REMOVABLE_SUFFIXES = {".lua", ".pkg"}


def _is_owned_legacy_sdk_entry(entry: Path) -> bool:
    return entry.name.lower() in OWNED_LEGACY_SDK_NAMES


def _stale_plugin_entries(source: Path, target: Path) -> list[Path]:
    """Entries under plugins/ the source no longer ships.

    The package set is per platform: a Windows-only package (network.sim,
    sim.lagcomp, render.*) has no source directory in a Linux checkout, and the
    handlers the host used to load from `plugins/*.lua` are compiled in now. A
    copy-only deploy would leave the previous tree's copies behind, and the scan
    would parse a manifest whose keys this build does not know. Only `plugins/` is
    eligible, and only package directories plus `.lua`/`.pkg` files there; every other
    path in the mod tree is copied, never removed.
    """
    src_plugins = source / "plugins"
    dst_plugins = target / "plugins"
    if (
        not src_plugins.is_dir()
        or _is_reparse_or_symlink(dst_plugins)
        or not dst_plugins.is_dir()
    ):
        return []
    stale: list[Path] = []
    for entry in sorted(dst_plugins.iterdir()):
        if _is_reparse_or_symlink(entry):
            continue  # never traverse or delete through a symlink/junction
        if (src_plugins / entry.name).exists():
            continue
        if entry.is_dir():
            stale.append(entry)
        elif entry.is_file() and entry.suffix in PLUGIN_DIR_REMOVABLE_SUFFIXES:
            stale.append(entry)
    return stale


def _allowed_plugin_files(
    source_pkg: Path, pkg_name: str, module_suffix: str, packaged: bool
) -> set[Path]:
    """Package-relative files a deploy may leave inside one plugins/<pkg> dir."""
    allowed: set[Path] = set()
    if not source_pkg.is_dir():
        return allowed
    package_root = Path("plugins") / pkg_name
    for path in source_pkg.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(source_pkg)
        allowed.add(rel)
        name = rel.name
        if packaged:
            allowed.add(
                _deploy_twin_rel(package_root / rel, module_suffix).relative_to(package_root)
            )
        if _is_twin(name, module_suffix):
            allowed.add(rel.with_name(name[: -len(".pkg")]))
    return allowed


def _stale_package_files(
    source: Path, target: Path, module_suffix: str, packaged: bool
) -> list[Path]:
    """Files inside plugins/<pkg>/ that source no longer ships (removed provider,
    removed private dependency, removed .pkg twin or materialized dll)."""
    src_plugins = source / "plugins"
    dst_plugins = target / "plugins"
    if (
        not src_plugins.is_dir()
        or _is_reparse_or_symlink(dst_plugins)
        or not dst_plugins.is_dir()
    ):
        return []
    stale: list[Path] = []
    for pkg in sorted(dst_plugins.iterdir()):
        if _is_reparse_or_symlink(pkg):
            continue  # never traverse or delete through a symlink/junction
        if not pkg.is_dir() or pkg.name.rfind("plugin_", 0) != 0:
            continue
        src_pkg = src_plugins / pkg.name
        if not src_pkg.is_dir():
            continue  # whole package directory is pruned by _stale_plugin_entries
        allowed = _allowed_plugin_files(src_pkg, pkg.name, module_suffix, packaged)
        for dirpath, dirnames, filenames in os.walk(pkg):
            dirnames[:] = sorted(
                d for d in dirnames if not _is_reparse_or_symlink(Path(dirpath, d))
            )
            for name in sorted(filenames):
                path = Path(dirpath, name)
                if _is_reparse_or_symlink(path):
                    continue
                if path.relative_to(pkg) not in allowed:
                    stale.append(path)
    return stale


def _stale_legacy_layout(
    source: Path, target: Path, module_suffix: str, packaged: bool
) -> list[Path]:
    """Retired deps/<owned private dep> files and stale plugin-dir files."""
    stale: list[Path] = []
    target_deps = target / "deps"
    if not _is_reparse_or_symlink(target_deps) and target_deps.is_dir():
        for entry in sorted(target_deps.iterdir()):
            if _is_reparse_or_symlink(entry):
                continue
            if entry.is_file() and entry.name.lower() in LEGACY_PRIVATE_DEP_NAMES:
                stale.append(entry)
    stale.extend(_stale_package_files(source, target, module_suffix, packaged))
    return stale


def _owned_legacy_sdk_files(target: Path) -> list[Path]:
    legacy_sdk = target / "sdk"
    if _is_reparse_or_symlink(legacy_sdk) or not legacy_sdk.is_dir():
        return []
    owned: list[Path] = []
    for entry in sorted(legacy_sdk.iterdir()):
        if _is_reparse_or_symlink(entry):
            continue
        if entry.is_file() and _is_owned_legacy_sdk_entry(entry):
            owned.append(entry)
    return owned


def deploy(
    source: Path,
    target: Path,
    *,
    dry_run: bool = False,
    game_dir: Path | None = None,
    shell: bool = True,
) -> dict[str, object]:
    """Copy the package in `source` into `target`; returns counters."""
    module_suffix = platform_module_suffix()
    _require_real_dir(target, "target")
    _require_real_dir(target / "plugins", "target/plugins")
    _require_real_dir(target / "deps", "target/deps")
    packaged = tree_is_packaged(target, module_suffix) if target.is_dir() else False
    files = _payload(source)
    for rel in files:
        _reject_linked_components(target / rel, target)
        if packaged:
            twin_rel = _deploy_twin_rel(rel, module_suffix)
            if twin_rel != rel:
                _reject_linked_components(target / twin_rel, target)
    copied = unchanged = twins = 0
    errors: list[str] = []

    for rel in files:
        src = source / rel
        dst = target / rel
        try:
            changed = (
                not (dst.is_file() and _same_bytes(src, dst))
                if dry_run
                else _copy_if_changed(src, dst, target_root=target)
            )
        except OSError as exc:
            # A module the running game has mapped can be neither overwritten nor
            # deleted; report it and keep the rest of the deploy going.
            errors.append("%s: %s" % (rel.as_posix(), exc.strerror or exc))
            continue
        copied += 1 if changed else 0
        unchanged += 0 if changed else 1
        if not packaged:
            continue
        twin_rel = _deploy_twin_rel(rel, module_suffix)
        if twin_rel == rel:
            continue
        twins += 1
        if dry_run:
            continue
        try:
            _copy_if_changed(src, target / twin_rel, target_root=target)
        except OSError as exc:
            errors.append("%s: %s" % (twin_rel.as_posix(), exc.strerror or exc))

    pruned: list[str] = []
    # Legacy Mod/sdk: only this project's retired provider files, never links,
    # and the directory only when it ends up completely empty (unknown user
    # files keep it alive).
    sdk_dir = target / "sdk"
    sdk_files = _owned_legacy_sdk_files(target)
    for owned in sdk_files:
        rel = owned.relative_to(target).as_posix()
        pruned.append(rel)
        if dry_run:
            continue
        try:
            owned.unlink()
        except OSError as exc:
            errors.append("%s: %s" % (rel, exc.strerror or exc))
    if not _is_reparse_or_symlink(sdk_dir) and sdk_dir.is_dir():
        try:
            remaining = list(sdk_dir.iterdir())
        except OSError:
            remaining = []
        if dry_run:
            would_be_empty = all(
                _is_owned_legacy_sdk_entry(entry) and not _is_reparse_or_symlink(entry)
                for entry in remaining
            )
        else:
            would_be_empty = not remaining
        if would_be_empty:
            pruned.append("sdk")
            if not dry_run:
                try:
                    sdk_dir.rmdir()
                except OSError as exc:
                    errors.append("sdk: %s" % (exc.strerror or exc))
    stale_entries = _stale_plugin_entries(source, target)
    stale_entries.extend(_stale_legacy_layout(source, target, module_suffix, packaged))
    stale_entries = sorted(
        set(stale_entries),
        key=lambda p: p.relative_to(target).as_posix(),
    )
    for stale in stale_entries:
        if _is_reparse_or_symlink(stale):
            continue  # never delete through/at a symlink or junction
        rel = stale.relative_to(target).as_posix()
        pruned.append(rel)
        if dry_run:
            continue
        try:
            if stale.is_dir():
                shutil.rmtree(stale)
            else:
                stale.unlink()
        except OSError as exc:
            errors.append("%s: %s" % (rel, exc.strerror or exc))

    result: dict[str, object] = {
        "target": target,
        "packaged": packaged,
        "files": len(files),
        "copied": copied,
        "unchanged": unchanged,
        "twins": twins,
        "pruned": pruned,
        "shell": None,
        "runtime": [],
        "errors": errors,
    }

    if shell and game_dir:
        src_shell = source / SHELL_REL
        dst_bin = game_dir / "bin64"
        if src_shell.is_file() and dst_bin.is_dir():
            try:
                if not dry_run:
                    _copy_if_changed(src_shell, dst_bin / src_shell.name,
                                     target_root=game_dir)
                result["shell"] = dst_bin / src_shell.name
            except OSError as exc:
                errors.append("bin64/Winmm.dll: %s" % (exc.strerror or exc))
            runtime = _shell_runtime(source)
            for src in runtime:
                try:
                    if not dry_run:
                        _copy_if_changed(src, dst_bin / src.name, target_root=game_dir)
                    result["runtime"].append(src.name)
                except OSError as exc:
                    errors.append("bin64/%s: %s" % (src.name, exc.strerror or exc))
    return result


def _shell_runtime(source: Path) -> list[Path]:
    """Every dll staged beside the shell (the app-local VC++ runtime set).

    Mirrors install.bat, which copies every non-Winmm dll of bin64/windows into
    <game>/bin64. The shell's imports (MSVCP140 / VCRUNTIME140 / VCRUNTIME140_1)
    resolve there at process init, and Injector.dll / the plugins reach the same
    copy through LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, so the machine-wide
    redistributable no longer decides whether the game starts.
    """
    shell_dir = source / SHELL_REL.parent
    if not shell_dir.is_dir():
        return []
    found = [
        path
        for path in shell_dir.glob("*.dll")
        if path.is_file() and path.name.lower() != SHELL_REL.name.lower()
    ]
    return sorted(found, key=lambda p: p.name.lower())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="deploy_mod.py",
        description="Copy the built Mod package into the game's mod directory (no junction).",
    )
    parser.add_argument("--source", type=Path, default=REPO_ROOT / "Mod",
                        help="packaged mod tree to deploy (default: <repo>/Mod)")
    parser.add_argument("--target", type=Path,
                        help="mod directory to write into (default: workshop item, else mods/<folder>)")
    parser.add_argument("--game-dir", type=Path,
                        help="game root (default: GAME_DIR from cmake/GameDir.cmake, else Steam)")
    parser.add_argument("--mod-folder", default="DontStarveLuaJit2",
                        help="mods/<folder> used when the Workshop item is absent")
    parser.add_argument("--workshop-item", default=WORKSHOP_ITEM,
                        help="Workshop item id (default: %s)" % WORKSHOP_ITEM)
    parser.add_argument("--no-shell", action="store_true",
                        help="do not copy the shell or its app-local VC++ runtime into <game>/bin64")
    parser.add_argument("--dry-run", action="store_true", help="print the plan, copy nothing")
    parser.add_argument("--quiet", action="store_true", help="only print warnings and errors")
    args = parser.parse_args(argv)

    def log(msg: str) -> None:
        if not args.quiet:
            print(msg)

    source = args.source.resolve()
    if not (source / "modinfo.lua").is_file():
        print("deploy: %s is not a mod package (modinfo.lua missing)" % source, file=sys.stderr)
        return 1

    game_dir = args.game_dir.resolve() if args.game_dir else detect_game_dir()
    # Keep the path as given (absolute, not resolved): resolving an existing
    # symlink/junction --target would dereference it and hide the link from
    # deploy()'s reparse-point rejection.
    override = (
        Path(os.path.abspath(os.path.expanduser(str(args.target))))
        if args.target is not None
        else None
    )
    target, reason = resolve_target(override, game_dir, args.mod_folder, args.workshop_item)
    if target is None:
        print("deploy: game directory not found; pass --game-dir or --target", file=sys.stderr)
        return 1

    log("deploy: source  %s" % source)
    log("deploy: target  %s  (%s)" % (target, reason))
    if args.dry_run:
        log("deploy: dry run, nothing is written")

    try:
        result = deploy(
            source,
            target,
            dry_run=args.dry_run,
            game_dir=game_dir,
            shell=not args.no_shell,
        )
    except (OSError, RuntimeError, ValueError) as exc:
        print("deploy: failed: %s" % exc, file=sys.stderr)
        return 1

    log(
        "deploy: %d file(s): %d copied, %d unchanged, %d .pkg twin(s)%s"
        % (
            result["files"],
            result["copied"],
            result["unchanged"],
            result["twins"],
            "" if result["packaged"] else " (source tree, no twins)",
        )
    )
    if result["pruned"]:
        log("deploy: pruned  %s (not shipped by this platform's build)"
            % ", ".join(result["pruned"]))
    if result["shell"]:
        log("deploy: shell   %s" % result["shell"])
        if result["runtime"]:
            log(
                "deploy: runtime %d dll(s) -> %s"
                % (len(result["runtime"]), result["shell"].parent)
            )
    elif not args.no_shell and sys.platform.startswith("win"):
        log("deploy: shell   skipped (no bin64/windows/Winmm.dll or no game bin64)")

    errors = result["errors"]
    if errors:
        for line in errors:
            print("deploy: failed  %s" % line, file=sys.stderr)
        print(
            "deploy: %d file(s) could not be written; close the game (mapped modules "
            "cannot be replaced) and re-run." % len(errors),
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
