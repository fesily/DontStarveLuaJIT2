#!/usr/bin/env python3
"""Fixture tests for tools/gen_plugins_manifest.py.

Every identity assertion goes through the real `ds_plugin_modinfo_tool`, so the
catalogue format and the package-manifest parser are tested together:

    test_gen_plugins_manifest.py --manifest-tool <path to ds_plugin_modinfo_tool>
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools" / "gen_plugins_manifest.py"

MANIFEST_TOOL: Path | None = None


def manifest_tool() -> Path:
    if MANIFEST_TOOL is None:
        raise RuntimeError("--manifest-tool was not provided")
    return MANIFEST_TOOL


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _package(
    plugins: Path,
    stem: str,
    *,
    manifest: str,
    module_bytes: bytes = b"module-bytes",
    ext: str = ".dll",
    with_lua: bool = False,
) -> Path:
    pkg = plugins / stem
    pkg.mkdir(parents=True)
    (pkg / f"{stem}{ext}").write_bytes(module_bytes)
    (pkg / "modinfo.lua").write_text(manifest, encoding="utf-8")
    if with_lua:
        (pkg / "modmain.lua").write_text("-- lua face\n", encoding="utf-8")
        scripts = pkg / "scripts"
        scripts.mkdir()
        (scripts / "fork_save.lua").write_text("-- fork save\n", encoding="utf-8")
    return pkg


def _manifest(
    plugin_id: str,
    version: str = "1.0.0",
    *,
    native: bool = True,
    stamp: str | None = "Release",
) -> str:
    text = f'plugin_id = "{plugin_id}"\nversion = "{version}"\n'
    if native:
        text += 'phases = { "EarlyNative" }\n'
        text += 'native = {}\n'
    if stamp is not None:
        text += f'plugin_build_config = "{stamp}"\n'
    return text


def _generate(td: Path, platform: str = "windows", *, extra: list[str] | None = None) -> subprocess.CompletedProcess:
    plug = td / "plugins"
    out = td / "partial.json"
    args = [
        sys.executable,
        str(SCRIPT),
        "--plugins-dir",
        str(plug),
        "--platform",
        platform,
        "--repo",
        "fesily/DontStarveLuaJIT2",
        "--release-tag",
        "v0.0.0-test",
        "--mod-version",
        "0.0.0",
        "--manifest-tool",
        str(manifest_tool()),
        "--build-config",
        "Release",
        "--out-manifest",
        str(out),
        "--out-zips-dir",
        str(td / "zips"),
    ]
    if extra:
        args.extend(extra)
    completed = subprocess.run(args, capture_output=True, text=True)
    completed.out_path = out  # type: ignore[attr-defined]
    return completed


class GenPluginsManifestTest(unittest.TestCase):
    def test_package_catalogue_zip_and_stamp(self) -> None:
        with tempfile.TemporaryDirectory() as td_raw:
            td = Path(td_raw)
            plug = td / "plugins"
            pkg = _package(plug, "plugin_save_fork",
                           manifest=_manifest("save.fork"), with_lua=True)
            expected_sha = _sha256(pkg / "plugin_save_fork.dll")

            completed = _generate(td)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            # No sidecar identity file is written any more: modinfo.lua is it.
            self.assertFalse((pkg / "plugin_save_fork.meta.json").exists())

            partial = json.loads(completed.out_path.read_text(encoding="utf-8"))  # type: ignore[attr-defined]
            self.assertEqual(partial["schema_version"], 2)
            self.assertEqual(partial["abi_version"], "3")
            self.assertEqual(partial["platform"], "windows")
            self.assertEqual(len(partial["plugins"]), 1)
            entry = partial["plugins"][0]
            self.assertEqual(entry["id"], "save.fork")
            self.assertEqual(entry["version"], "1.0.0")
            plat = entry["platforms"]["windows"]
            self.assertEqual(plat["asset"], "plugin_save_fork-1.0.0-windows.zip")
            self.assertEqual(plat["sha256"], expected_sha)
            self.assertEqual(plat["module"], "plugin_save_fork.dll")
            self.assertEqual(plat["package"], "plugin_save_fork")
            self.assertEqual(plat["build_config"], "Release")
            for required in ("plugin_save_fork.dll", "modinfo.lua", "modmain.lua",
                             "scripts/fork_save.lua"):
                self.assertIn(required, plat["files"])
            self.assertNotIn("plugin_save_fork.meta.json", plat["files"])

            zip_path = td / "zips" / "plugin_save_fork-1.0.0-windows.zip"
            self.assertTrue(zip_path.is_file())
            with zipfile.ZipFile(zip_path) as zf:
                names = set(zf.namelist())
            self.assertIn("modinfo.lua", names)
            self.assertNotIn("plugin_save_fork.meta.json", names)

    def test_version_bump_changes_asset_but_not_module_hash(self) -> None:
        with tempfile.TemporaryDirectory() as td_raw:
            td = Path(td_raw)
            plug = td / "plugins"
            pkg = _package(plug, "plugin_dummy", manifest=_manifest("debug.dummy"))
            module_sha = _sha256(pkg / "plugin_dummy.dll")

            first = _generate(td)
            self.assertEqual(first.returncode, 0, first.stderr)
            first_cat = json.loads(first.out_path.read_text(encoding="utf-8"))  # type: ignore[attr-defined]

            (pkg / "modinfo.lua").write_text(
                _manifest("debug.dummy", "1.0.1"), encoding="utf-8")

            second = _generate(td)
            self.assertEqual(second.returncode, 0, second.stderr)
            second_cat = json.loads(second.out_path.read_text(encoding="utf-8"))  # type: ignore[attr-defined]

            self.assertEqual(first_cat["plugins"][0]["version"], "1.0.0")
            self.assertEqual(
                first_cat["plugins"][0]["platforms"]["windows"]["asset"],
                "plugin_dummy-1.0.0-windows.zip",
            )
            self.assertEqual(second_cat["plugins"][0]["version"], "1.0.1")
            self.assertEqual(
                second_cat["plugins"][0]["platforms"]["windows"]["asset"],
                "plugin_dummy-1.0.1-windows.zip",
            )
            # Same module bytes: only the manifest changed.
            self.assertEqual(
                second_cat["plugins"][0]["platforms"]["windows"]["sha256"], module_sha)

    def test_rejects_packages_that_cannot_be_shipped(self) -> None:
        cases = {
            "missing manifest": (
                lambda pkg: (pkg / "modinfo.lua").unlink(),
                "missing modinfo.lua",
            ),
            "no native table": (
                lambda pkg: (pkg / "modinfo.lua").write_text(
                    _manifest("debug.dummy", native=False), encoding="utf-8"),
                "no native table",
            ),
            "stamp mismatch": (
                lambda pkg: (pkg / "modinfo.lua").write_text(
                    _manifest("debug.dummy", stamp="Debug"), encoding="utf-8"),
                "does not match --build-config",
            ),
            "non semver version": (
                lambda pkg: (pkg / "modinfo.lua").write_text(
                    _manifest("debug.dummy", "1.0"), encoding="utf-8"),
                "is not X.Y.Z",
            ),
            "unstamped manifest": (
                lambda pkg: (pkg / "modinfo.lua").write_text(
                    _manifest("debug.dummy", stamp=None), encoding="utf-8"),
                "does not match --build-config",
            ),
        }
        for label, (mutate, message) in cases.items():
            with self.subTest(label), tempfile.TemporaryDirectory() as td_raw:
                td = Path(td_raw)
                plug = td / "plugins"
                pkg = _package(plug, "plugin_dummy", manifest=_manifest("debug.dummy"))
                mutate(pkg)
                completed = _generate(td)
                self.assertNotEqual(completed.returncode, 0, label)
                self.assertIn(message, completed.stderr)

    def test_rejects_duplicate_ids_and_ambiguous_platform_modules(self) -> None:
        with tempfile.TemporaryDirectory() as td_raw:
            td = Path(td_raw)
            plug = td / "plugins"
            _package(plug, "plugin_dummy", manifest=_manifest("debug.dummy"))
            _package(plug, "plugin_other", manifest=_manifest("debug.dummy"))
            completed = _generate(td)
            self.assertNotEqual(completed.returncode, 0)
            self.assertIn("duplicate plugin_id", completed.stderr)

        with tempfile.TemporaryDirectory() as td_raw:
            td = Path(td_raw)
            plug = td / "plugins"
            # macOS accepts .dylib and .so: two current-platform candidates in one
            # package is ambiguous, not a silent pick.
            pkg = _package(plug, "plugin_dummy", manifest=_manifest("debug.dummy"))
            (pkg / "plugin_dummy.dll").rename(pkg / "plugin_dummy.dylib")
            (pkg / "plugin_dummy.so").write_bytes(b"second module")
            completed = _generate(td, platform="macos")
            self.assertNotEqual(completed.returncode, 0)
            self.assertIn("more than one", completed.stderr)

    def test_flat_module_is_not_a_package(self) -> None:
        with tempfile.TemporaryDirectory() as td_raw:
            td = Path(td_raw)
            plug = td / "plugins"
            plug.mkdir()
            (plug / "plugin_flat.dll").write_bytes(b"stale flat module")
            completed = _generate(td)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            partial = json.loads(completed.out_path.read_text(encoding="utf-8"))  # type: ignore[attr-defined]
            self.assertEqual(partial["plugins"], [])

    def test_reserve_validates_dependency_id_spaces(self) -> None:
        """The generated identity list is also the config-time dependency gate."""
        def reserve(root: Path, *manifests: str) -> subprocess.CompletedProcess:
            out = root / "ids.inc"
            return subprocess.run(
                [str(manifest_tool()), "reserve", str(out)] + list(manifests),
                capture_output=True,
                text=True,
            )

        with tempfile.TemporaryDirectory() as td_raw:
            td = Path(td_raw)
            (td / "plugin_a").mkdir()
            (td / "plugin_b").mkdir()
            (td / "plugin_b" / "modinfo.lua").write_text(
                'plugin_id = "x.b"\nversion = "1.0.0"\nphases = { "EarlyNative" }\nnative = {}\n',
                encoding="utf-8")
            a = td / "plugin_a" / "modinfo.lua"
            b = td / "plugin_b" / "modinfo.lua"

            # native.depends -> a package that has a native face: accepted
            a.write_text(
                'plugin_id = "x.a"\nversion = "1.0.0"\nphases = { "EarlyNative" }\n'
                'native = { depends = { "x.b" } }\n', encoding="utf-8")
            completed = reserve(td, str(a), str(b))
            self.assertEqual(completed.returncode, 0, completed.stderr)

            # native.depends -> a Lua-only package: refused (the edge would vanish)
            (td / "plugin_b" / "modinfo.lua").write_text(
                'plugin_id = "x.b"\nversion = "1.0.0"\nphases = { "AfterModMain" }\n',
                encoding="utf-8")
            completed = reserve(td, str(a), str(b))
            self.assertNotEqual(completed.returncode, 0)
            self.assertIn("which has no native face", completed.stderr)

            # top-level depends -> an unknown package: refused
            a.write_text(
                'plugin_id = "x.a"\nversion = "1.0.0"\nphases = { "EarlyNative" }\n'
                'depends = { "x.nope" }\nnative = {}\n', encoding="utf-8")
            completed = reserve(td, str(a), str(b))
            self.assertNotEqual(completed.returncode, 0)
            self.assertIn("names unknown package 'x.nope'", completed.stderr)

    def _partial(self, platform: str, **overrides) -> dict:
        data = {
            "schema_version": 2,
            "repo": "fesily/DontStarveLuaJIT2",
            "release_tag": "v1.2.3",
            "mod_version": "1.2.3",
            "abi_version": "3",
            "platform": platform,
            "plugins": [
                {
                    "id": "debug.dummy",
                    "version": "1.0.0",
                    "platforms": {
                        platform: {
                            "available": True,
                            "asset": f"plugin_dummy-1.0.0-{platform}.zip",
                            "sha256": platform,
                            "module": "plugin_dummy.dll",
                            "files": ["plugin_dummy.dll", "modinfo.lua"],
                            "build_config": "Release",
                            "package": "plugin_dummy",
                        }
                    },
                }
            ],
        }
        data.update(overrides)
        return data

    def _merge(self, td: Path, partials: list[dict]) -> subprocess.CompletedProcess:
        paths = []
        for index, partial in enumerate(partials):
            path = td / f"partial-{index}.json"
            path.write_text(json.dumps(partial), encoding="utf-8")
            paths.append(str(path))
        return subprocess.run(
            [sys.executable, str(SCRIPT), "--merge", *paths, "--out", str(td / "out.json")],
            capture_output=True,
            text=True,
        )

    def test_merge_partials_and_bundle_zips(self) -> None:
        with tempfile.TemporaryDirectory() as td_raw:
            td = Path(td_raw)
            bundles = td / "bundles"
            bundles.mkdir()
            win_mod = bundles / "windows_Mod.zip"
            linux_mod = bundles / "linux_Mod.zip"
            win_mod.write_bytes(b"win-mod")
            linux_mod.write_bytes(b"linux-mod")
            paths = []
            for index, partial in enumerate(
                [self._partial("windows"), self._partial("linux")]
            ):
                path = td / f"partial-{index}.json"
                path.write_text(json.dumps(partial), encoding="utf-8")
                paths.append(str(path))
            completed = subprocess.run(
                [sys.executable, str(SCRIPT), "--merge", *paths,
                 "--bundle-zips", str(win_mod), str(linux_mod),
                 "--out", str(td / "out.json")],
                capture_output=True,
                text=True,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            merged = json.loads((td / "out.json").read_text(encoding="utf-8"))
            self.assertEqual(merged["schema_version"], 2)
            self.assertEqual(merged["abi_version"], "3")
            self.assertNotIn("platform", merged)
            plats = merged["plugins"][0]["platforms"]
            self.assertTrue(plats["windows"]["available"])
            self.assertTrue(plats["linux"]["available"])
            self.assertEqual(merged["bundle"]["windows"]["sha256"], _sha256(win_mod))
            self.assertEqual(merged["bundle"]["linux"]["sha256"], _sha256(linux_mod))

    def test_merge_rejects_incompatible_catalogues(self) -> None:
        cases = {
            "old schema": (
                [self._partial("windows", schema_version=1), self._partial("linux")],
                "schema_version 1",
            ),
            "abi drift": (
                [self._partial("windows", abi_version="1"), self._partial("linux")],
                "abi_version '3' differs from '1'",
            ),
            "cross-platform version": (
                [
                    self._partial("windows"),
                    self._partial("linux", plugins=[
                        {
                            "id": "debug.dummy",
                            "version": "2.0.0",
                            "platforms": self._partial("linux")["plugins"][0]["platforms"],
                        }
                    ]),
                ],
                "version differs across platforms",
            ),
            "duplicate platform": (
                [self._partial("windows"), self._partial("windows")],
                "platform windows appears twice",
            ),
        }
        for label, (partials, message) in cases.items():
            with self.subTest(label), tempfile.TemporaryDirectory() as td_raw:
                completed = self._merge(Path(td_raw), partials)
                self.assertNotEqual(completed.returncode, 0, label)
                self.assertIn(message, completed.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--manifest-tool")
    known, rest = parser.parse_known_args()
    if not known.manifest_tool:
        raise SystemExit("test_gen_plugins_manifest.py requires --manifest-tool <exe>")
    global MANIFEST_TOOL
    MANIFEST_TOOL = Path(known.manifest_tool)
    unittest.main(argv=[sys.argv[0]] + rest)


if __name__ == "__main__":
    main()
