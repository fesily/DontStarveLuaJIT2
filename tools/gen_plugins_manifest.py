#!/usr/bin/env python3
"""Generate per-platform plugin asset catalogues, per-plugin zips and the merged catalogue.

The single source of truth for a plugin's identity is the `modinfo.lua` installed
next to its module. Everything here reads it through `ds_plugin_modinfo_tool`
(the Injector's own parser), never by scraping sources or a sidecar file:

    plugins/plugin_<stem>/plugin_<stem>.<dll|so|dylib>   module
    plugins/plugin_<stem>/modinfo.lua                    identity + native face
                                                        (+ plugin_build_config stamp)
    plugins/plugin_<stem>/modmain.lua, scripts/*.lua     optional Lua face

A package is a release asset only when it ships a module. Lua-only packages ride in
the whole-mod zip, not in the per-plugin catalogue.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

# Catalogue format. Version 2 moved identity into modinfo.lua and dropped the
# `.meta.json` sidecars; a consumer refuses anything else.
CATALOGUE_SCHEMA_VERSION = 2

VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
MODULE_EXTS = {".dll", ".so", ".dylib"}
BUILD_CONFIGS = ("Debug", "Release", "RelWithDebInfo", "MinSizeRel", "any")
PLATFORM_MODULE_EXTS = {
    "windows": (".dll",),
    "linux": (".so",),
    "macos": (".dylib", ".so"),
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def module_stem(path: Path) -> str:
    for ext in (".dylib", ".dll", ".so"):
        if path.name.endswith(ext):
            return path.name[: -len(ext)]
    return path.stem


def is_plugin_module(path: Path) -> bool:
    if not path.is_file():
        return False
    if path.suffix.lower() not in MODULE_EXTS:
        return False
    return path.name.startswith("plugin_")


def collect_package_lua_files(pkg_dir: Path) -> list[Path]:
    """modmain.lua + scripts/**/*.lua of a package (the Lua face, if any)."""
    files: list[Path] = []
    modmain = pkg_dir / "modmain.lua"
    if modmain.is_file():
        files.append(modmain)
    scripts = pkg_dir / "scripts"
    if scripts.is_dir():
        files.extend(sorted(p for p in scripts.rglob("*.lua") if p.is_file()))
    return files


def make_plugin_zip(zip_path: Path, members: Iterable[tuple[Path, str]]) -> None:
    """Write zip with (source_path, arcname) members. Arcnames may be nested."""
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for src, arcname in members:
            zf.write(src, arcname=arcname.replace("\\", "/"))


def inspect_manifest(tool: Path, manifest: Path) -> dict[str, Any]:
    """Run `plugin_modinfo_tool inspect <manifest>` and decode its JSON line."""
    try:
        completed = subprocess.run(
            [str(tool), "inspect", str(manifest)],
            check=True,
            capture_output=True,
            text=True,
        )
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or "").strip()
        raise RuntimeError(f"{manifest}: {detail or 'inspect failed'}") from exc
    except OSError as exc:
        raise RuntimeError(f"cannot run {tool}: {exc}") from exc
    line = (completed.stdout or "").strip().splitlines()
    if not line:
        raise RuntimeError(f"{manifest}: inspect produced no output")
    try:
        data = json.loads(line[-1])
    except ValueError as exc:
        raise RuntimeError(f"{manifest}: inspect output is not JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise RuntimeError(f"{manifest}: inspect output is not an object")
    return data


def iter_packages(plugins_dir: Path, platform: str) -> list[Path]:
    """plugins/<stem>/package dirs that carry a module for THIS platform."""
    wanted = PLATFORM_MODULE_EXTS[platform]
    packages: list[Path] = []
    if not plugins_dir.is_dir():
        return packages
    for entry in sorted(plugins_dir.iterdir()):
        if not entry.is_dir() or not entry.name.startswith("plugin_"):
            continue
        for ext in wanted:
            if (entry / f"{entry.name}{ext}").is_file():
                packages.append(entry)
                break
    return packages


def generate_partial(args: argparse.Namespace) -> int:
    plugins_dir = Path(args.plugins_dir)
    out_manifest = Path(args.out_manifest)
    out_zips_dir = Path(args.out_zips_dir) if args.out_zips_dir else None
    platform = args.platform
    tool = Path(args.manifest_tool)

    if not plugins_dir.is_dir():
        print(f"error: plugins dir missing: {plugins_dir}", file=sys.stderr)
        return 1
    if not tool.is_file():
        print(f"error: --manifest-tool not found: {tool}", file=sys.stderr)
        return 1

    wanted = PLATFORM_MODULE_EXTS[platform]
    plugins: list[dict[str, Any]] = []
    seen_ids: dict[str, str] = {}
    seen_stems: dict[str, Path] = {}
    abi_version: str | None = None

    for pkg_dir in iter_packages(plugins_dir, platform):
        stem = pkg_dir.name
        modules = [pkg_dir / f"{stem}{ext}" for ext in wanted]
        modules = [m for m in modules if m.is_file()]
        if not modules:
            continue
        if len(modules) > 1:
            names = ", ".join(m.name for m in modules)
            print(
                f"error: {stem}: more than one {platform} module in the package ({names})",
                file=sys.stderr,
            )
            return 1
        module_path = modules[0]
        if stem in seen_stems:
            print(
                f"error: duplicate package stem {stem!r} ({seen_stems[stem]} and {pkg_dir})",
                file=sys.stderr,
            )
            return 1
        seen_stems[stem] = pkg_dir

        manifest_path = pkg_dir / "modinfo.lua"
        if not manifest_path.is_file():
            print(f"error: {stem}: missing modinfo.lua next to the module", file=sys.stderr)
            return 1
        try:
            info = inspect_manifest(tool, manifest_path)
        except RuntimeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1

        plugin_id = str(info.get("id") or "")
        version = str(info.get("version") or "")
        if not plugin_id:
            print(f"error: {stem}: modinfo.lua declares no plugin_id", file=sys.stderr)
            return 1
        if not info.get("native"):
            print(f"error: {stem}: ships a module but no native table", file=sys.stderr)
            return 1
        if not VERSION_RE.match(version):
            print(
                f"error: {stem}: version {version!r} is not X.Y.Z (a released package "
                f"needs a semantic version)",
                file=sys.stderr,
            )
            return 1
        stamp = info.get("build_config")
        if stamp != args.build_config:
            print(
                f"error: {stem}: build stamp {stamp!r} does not match --build-config "
                f"{args.build_config!r} (rebuild/reinstall the module for this config)",
                file=sys.stderr,
            )
            return 1
        entry_abi = str(info.get("abi_version") or "")
        if abi_version is None:
            abi_version = entry_abi
        elif abi_version != entry_abi:
            print(
                f"error: {stem}: module ABI {entry_abi} differs from {abi_version}",
                file=sys.stderr,
            )
            return 1
        if plugin_id in seen_ids:
            print(
                f"error: duplicate plugin_id {plugin_id!r} ({seen_ids[plugin_id]} and {stem})",
                file=sys.stderr,
            )
            return 1
        seen_ids[plugin_id] = stem

        digest = sha256_file(module_path)
        asset = f"{stem}-{version}-{platform}.zip"

        members: list[tuple[Path, str]] = []
        files: list[str] = []

        def add_member(path: Path, arcname: str) -> None:
            arc = arcname.replace("\\", "/")
            if arc in files:
                return
            members.append((path, arc))
            files.append(arc)

        add_member(module_path, module_path.name)
        add_member(manifest_path, "modinfo.lua")
        for lua_path in collect_package_lua_files(pkg_dir):
            add_member(lua_path, lua_path.relative_to(pkg_dir).as_posix())

        if out_zips_dir is not None:
            make_plugin_zip(out_zips_dir / asset, members)

        plugins.append(
            {
                "id": plugin_id,
                "version": version,
                "platforms": {
                    platform: {
                        "available": True,
                        "asset": asset,
                        "sha256": digest,
                        "module": module_path.name,
                        "files": files,
                        "build_config": args.build_config,
                        "package": stem,
                    }
                },
            }
        )

    plugins.sort(key=lambda p: p["id"])
    partial: dict[str, Any] = {
        "schema_version": CATALOGUE_SCHEMA_VERSION,
        "repo": args.repo,
        "release_tag": args.release_tag,
        "mod_version": args.mod_version,
        "abi_version": abi_version or "3",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "platform": platform,
        "plugins": plugins,
    }
    out_manifest.parent.mkdir(parents=True, exist_ok=True)
    out_manifest.write_text(
        json.dumps(partial, indent=2, sort_keys=False) + "\n", encoding="utf-8"
    )
    return 0


def platform_from_mod_zip_name(name: str) -> str | None:
    # windows_Mod.zip / linux_Mod.zip / macos_Mod.zip
    m = re.match(r"^(windows|linux|macos)_Mod\.zip$", name)
    return m.group(1) if m else None


def merge_manifests(args: argparse.Namespace) -> int:
    partial_paths = [Path(p) for p in args.merge]
    if not partial_paths:
        print("error: --merge requires at least one partial path", file=sys.stderr)
        return 1

    merged_plugins: dict[str, dict[str, Any]] = {}
    top: dict[str, Any] = {
        "schema_version": None,
        "repo": None,
        "release_tag": None,
        "mod_version": None,
        "abi_version": None,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }

    for path in partial_paths:
        data = json.loads(path.read_text(encoding="utf-8"))
        # A catalogue a consumer cannot use must never be published: schema and
        # module ABI are hard across every platform partial.
        schema = data.get("schema_version")
        if schema != CATALOGUE_SCHEMA_VERSION:
            print(
                f"error: {path}: schema_version {schema!r} is not "
                f"{CATALOGUE_SCHEMA_VERSION}",
                file=sys.stderr,
            )
            return 1
        if top["schema_version"] is None:
            top["schema_version"] = schema
        abi = data.get("abi_version")
        if abi is None:
            print(f"error: {path}: missing abi_version", file=sys.stderr)
            return 1
        if top["abi_version"] is None:
            top["abi_version"] = abi
        elif top["abi_version"] != abi:
            print(
                f"error: {path}: abi_version {abi!r} differs from {top['abi_version']!r}",
                file=sys.stderr,
            )
            return 1
        for key in ("repo", "release_tag", "mod_version"):
            if data.get(key) is not None:
                if top[key] is None:
                    top[key] = data[key]
                elif top[key] != data[key]:
                    print(
                        f"warning: conflicting {key}: {top[key]!r} vs {data[key]!r} ({path})",
                        file=sys.stderr,
                    )
        for entry in data.get("plugins", []):
            pid = entry["id"]
            slot = merged_plugins.setdefault(
                pid,
                {
                    "id": pid,
                    "version": entry.get("version", ""),
                    "platforms": {},
                },
            )
            entry_version = entry.get("version", "")
            if slot["version"] and entry_version and slot["version"] != entry_version:
                print(
                    f"error: {pid}: version differs across platforms "
                    f"({slot['version']} vs {entry_version} in {path})",
                    file=sys.stderr,
                )
                return 1
            if not slot["version"]:
                slot["version"] = entry_version
            for plat, info in entry.get("platforms", {}).items():
                if plat in slot["platforms"]:
                    print(
                        f"error: {pid}: platform {plat} appears twice ({path})",
                        file=sys.stderr,
                    )
                    return 1
                slot["platforms"][plat] = info

    plugins_list = sorted(merged_plugins.values(), key=lambda p: p["id"])
    result: dict[str, Any] = {
        "schema_version": int(top["schema_version"] or CATALOGUE_SCHEMA_VERSION),
        "repo": top["repo"] or "",
        "release_tag": top["release_tag"] or "",
        "mod_version": top["mod_version"] or "",
        "abi_version": top["abi_version"] or "",
        "generated_at": top["generated_at"],
        "plugins": plugins_list,
    }

    bundle_paths: list[Path] = []
    if args.bundle_zips:
        for pattern in args.bundle_zips:
            p = Path(pattern)
            if p.is_file():
                bundle_paths.append(p)
            else:
                # Allow shell-expanded globs that failed to expand on Windows.
                parent = p.parent if p.parent != Path("") else Path(".")
                if parent.is_dir():
                    bundle_paths.extend(sorted(parent.glob(p.name)))

    if bundle_paths:
        bundle: dict[str, Any] = {}
        for zp in bundle_paths:
            plat = platform_from_mod_zip_name(zp.name)
            if plat is None:
                print(f"warning: skip unrecognized bundle zip {zp.name}", file=sys.stderr)
                continue
            bundle[plat] = {"asset": zp.name, "sha256": sha256_file(zp)}
        if bundle:
            result["bundle"] = bundle

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--merge",
        nargs="*",
        default=None,
        metavar="PARTIAL",
        help="Merge platform partial catalogues into one plugin-assets.json",
    )
    p.add_argument(
        "--bundle-zips",
        nargs="*",
        default=None,
        metavar="ZIP",
        help="Optional Mod zips for merged bundle sha256 entries",
    )
    p.add_argument("--out", default=None, help="Output path for --merge mode")

    p.add_argument("--plugins-dir", default=None, help="Installed plugins directory")
    p.add_argument(
        "--platform",
        default=None,
        choices=("windows", "linux", "macos"),
        help="Platform key for the partial catalogue",
    )
    p.add_argument("--repo", default=None, help="GitHub owner/repo")
    p.add_argument("--release-tag", default=None, help="Release / preview tag")
    p.add_argument("--mod-version", default=None, help="Monorepo mod version")
    p.add_argument(
        "--manifest-tool",
        default=None,
        help="ds_plugin_modinfo_tool executable (writes its path to "
        "$<CONFIG>/plugin_modinfo_tool_path.txt at configure time)",
    )
    p.add_argument("--out-manifest", default=None, help="Partial catalogue output path")
    p.add_argument(
        "--out-zips-dir",
        default=None,
        help="Directory for per-plugin zip packages",
    )
    p.add_argument(
        "--build-config",
        required=False,
        default=None,
        choices=list(BUILD_CONFIGS),
        help="Build configuration the installed modules were built for; every "
        "package's modinfo.lua stamp must match it.",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.merge is not None:
        if args.out is None:
            print("error: --merge requires --out", file=sys.stderr)
            return 2
        # When invoked as `--merge a b --out x`, nargs='*' captures a b.
        if len(args.merge) == 0:
            print("error: --merge requires partial catalogue paths", file=sys.stderr)
            return 2
        return merge_manifests(args)

    required = {
        "plugins_dir": args.plugins_dir,
        "platform": args.platform,
        "repo": args.repo,
        "release_tag": args.release_tag,
        "mod_version": args.mod_version,
        "manifest_tool": args.manifest_tool,
        "build_config": args.build_config,
        "out_manifest": args.out_manifest,
    }
    missing = [k for k, v in required.items() if not v]
    if missing:
        print(
            "error: generate mode requires "
            + ", ".join("--" + m.replace("_", "-") for m in missing),
            file=sys.stderr,
        )
        return 2
    return generate_partial(args)


if __name__ == "__main__":
    raise SystemExit(main())
