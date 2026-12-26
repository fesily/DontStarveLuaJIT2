#!/usr/bin/env python3
"""tools/deploy_mod.py: one-way copy into the game mod dir (no junction).

Focus: target resolution (Workshop item vs mods/<folder>), the packaged-tree
twins that keep a developer build from being reverted/pruned at boot, and the
skip rules that must not leak build scaffolding into the live mod folder.
"""

from __future__ import annotations

import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools"
sys.path.insert(0, str(TOOLS))

import deploy_mod as dm  # noqa: E402

PAYLOAD = {
    "modinfo.lua": "x",
    "Injector.dll": "pe-root",
    "Injector.pdb": "sym",
    "Injector.lib": "link",
    "deps/lua51DS.dll": "vm",
    "plugins/plugin_dummy/plugin_dummy.dll": "plugin",
    "plugins/update_pending/plugin_dummy.dll": "stale",
    "plugins/.ds_plugin_update.lock": "lock",
    "bin64/windows/Winmm.dll": "shell",
    "signatures_client.json": "{}",
}


def make_tree(root: Path, extra: dict[str, str] | None = None) -> Path:
    for name, body in {**PAYLOAD, **(extra or {})}.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body)
    return root


def snapshot(root: Path) -> dict[str, str]:
    return {
        p.relative_to(root).as_posix(): p.read_text()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def make_dir_link(link: Path, target: Path) -> bool:
    """Directory junction on Windows (no privilege), symlink elsewhere."""
    link.parent.mkdir(parents=True, exist_ok=True)
    try:
        if os.name == "nt":
            result = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(link), str(target)],
                capture_output=True,
                check=False,
            )
            return result.returncode == 0 and link.exists()
        os.symlink(target, link, target_is_directory=True)
        return True
    except OSError:
        return False


def remove_dir_link(link: Path) -> None:
    if os.name == "nt":
        try:
            os.rmdir(link)
            return
        except OSError:
            pass
    try:
        os.unlink(link)
    except OSError:
        pass


class ResolveTargetTest(unittest.TestCase):
    def test_workshop_item_wins(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            steamapps = Path(td) / "steamapps"
            game = steamapps / "common" / "Don't Starve Together"
            (game / "bin64").mkdir(parents=True)
            item = steamapps / "workshop" / "content" / dm.APP_ID / dm.WORKSHOP_ITEM
            item.mkdir(parents=True)
            target, reason = dm.resolve_target(None, game, "DontStarveLuaJit2")
            self.assertEqual(target, item)
            self.assertEqual(reason, "workshop item")

    def test_falls_back_to_mods_folder(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            game = Path(td) / "steamapps" / "common" / "Don't Starve Together"
            (game / "bin64").mkdir(parents=True)
            target, reason = dm.resolve_target(None, game, "DevMod")
            self.assertEqual(target, game / "mods" / "DevMod")
            self.assertEqual(reason, "mods/<folder>")

    def test_override_beats_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            game = Path(td) / "steamapps" / "common" / "Don't Starve Together"
            (game / "bin64").mkdir(parents=True)
            override = Path(td) / "elsewhere"
            target, _ = dm.resolve_target(override, game, "DevMod")
            self.assertEqual(target, override)

    def test_no_game_dir(self) -> None:
        target, reason = dm.resolve_target(None, None, "DevMod")
        self.assertIsNone(target)
        self.assertEqual(reason, "unresolved")


class DeployTest(unittest.TestCase):
    def _setup(self) -> tuple[Path, Path, Path]:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        source = make_tree(root / "Mod")
        game = root / "steamapps" / "common" / "Don't Starve Together"
        (game / "bin64").mkdir(parents=True)
        return source, root / "target", game

    def test_copies_payload_and_skips_scaffolding(self) -> None:
        source, target, game = self._setup()
        dm.deploy(source, target, game_dir=game)
        names = sorted(snapshot(target))
        self.assertEqual(
            names,
            sorted(
                [
                    "Injector.dll",
                    "Injector.pdb",
                    "bin64/windows/Winmm.dll",
                    "deps/lua51DS.dll",
                    "modinfo.lua",
                    "plugins/plugin_dummy/plugin_dummy.dll",
                    "signatures_client.json",
                ]
            ),
        )

    def test_shell_goes_to_game_bin64(self) -> None:
        source, target, game = self._setup()
        result = dm.deploy(source, target, game_dir=game)
        self.assertEqual(result["shell"], game / "bin64" / "Winmm.dll")
        self.assertEqual((game / "bin64" / "Winmm.dll").read_text(), "shell")

    def test_no_shell(self) -> None:
        source, target, game = self._setup()
        result = dm.deploy(source, target, game_dir=game, shell=False)
        self.assertIsNone(result["shell"])
        self.assertFalse((game / "bin64" / "Winmm.dll").exists())

    def test_stale_platform_package_dir_is_pruned(self) -> None:
        source, target, game = self._setup()
        # A package this platform's build no longer ships (Windows-only before).
        stale = target / "plugins" / "plugin_network_sim"
        stale.mkdir(parents=True)
        (stale / "modinfo.lua").write_text("requires = { is_windows = true }")
        (stale / "plugin_network_sim.dll.pkg").write_text("old win build")
        # Anything that is not a built-in package dir is copied, never removed.
        keep = target / "plugins" / "update_pending"
        keep.mkdir(parents=True)
        (keep / "leftover.lua").write_text("scaffolding")

        result = dm.deploy(source, target, game_dir=game)

        self.assertEqual(result["pruned"], ["plugins/plugin_network_sim"])
        self.assertFalse(stale.exists())
        self.assertTrue((keep / "leftover.lua").is_file())

    def test_stale_plugin_lua_is_pruned(self) -> None:
        source, target, game = self._setup()
        # Scaffolding the host no longer loads (the old Lua plugin host files).
        (target / "plugins").mkdir(parents=True, exist_ok=True)
        (target / "plugins" / "host.lua").write_text("old host")
        (target / "plugins" / "init.lua").write_text("old registry")
        # Files outside plugins/ are never pruned, whatever their suffix.
        (target / "signatures_client.json").write_text("{}")

        result = dm.deploy(source, target, game_dir=game)

        self.assertIn("plugins/host.lua", result["pruned"])
        self.assertIn("plugins/init.lua", result["pruned"])
        self.assertFalse((target / "plugins" / "host.lua").exists())
        self.assertFalse((target / "plugins" / "init.lua").exists())
        self.assertTrue((target / "signatures_client.json").is_file())

    def test_dry_run_does_not_prune(self) -> None:
        source, target, game = self._setup()
        stale = target / "plugins" / "plugin_render_angle"
        stale.mkdir(parents=True)
        result = dm.deploy(source, target, game_dir=game, dry_run=True)
        self.assertEqual(result["pruned"], ["plugins/plugin_render_angle"])
        self.assertTrue(stale.is_dir())

    def test_source_tree_gets_no_twins(self) -> None:
        source, target, game = self._setup()
        result = dm.deploy(source, target, game_dir=game)
        self.assertFalse(result["packaged"])
        self.assertEqual(result["twins"], 0)
        self.assertFalse(list(target.rglob("*.pkg")))

    def test_packaged_tree_gets_identical_twins(self) -> None:
        source, target, game = self._setup()
        # Packaged detection is keyed on *this* platform's module suffix
        # (a foreign platform's twin must not switch the deploy into twin mode).
        stale = target / "deps" / ("lua51DS" + dm.platform_module_suffix() + ".pkg")
        stale.parent.mkdir(parents=True)
        stale.write_text("old build")
        result = dm.deploy(source, target, game_dir=game)
        self.assertTrue(result["packaged"])
        # Every loadable module gets its published twin, byte-identical.
        self.assertEqual((target / "Injector.dll.pkg").read_text(), "pe-root")
        self.assertEqual((target / "deps" / "lua51DS.dll.pkg").read_text(), "vm")
        self.assertEqual(
            (target / "plugins" / "plugin_dummy" / "plugin_dummy.dll.pkg").read_text(), "plugin"
        )
        # The shell is copied by install.bat, never mapped from the mod tree.
        self.assertFalse((target / "bin64" / "windows" / "Winmm.dll.pkg").exists())
        self.assertEqual(result["twins"], 3)

    def test_foreign_platform_twin_does_not_mark_packaged(self) -> None:
        source, target, game = self._setup()
        foreign = ".dll" if dm.platform_module_suffix() != ".dll" else ".so"
        stale = target / "deps" / ("lua51DS" + foreign + ".pkg")
        stale.parent.mkdir(parents=True)
        stale.write_text("other platform")
        result = dm.deploy(source, target, game_dir=game)
        self.assertFalse(result["packaged"])
        self.assertEqual(result["twins"], 0)
        self.assertFalse((target / "Injector.dll.pkg").exists())

    def test_second_run_is_a_no_op(self) -> None:
        source, target, game = self._setup()
        dm.deploy(source, target, game_dir=game)
        before = snapshot(target)
        result = dm.deploy(source, target, game_dir=game)
        self.assertEqual(result["copied"], 0)
        self.assertEqual(snapshot(target), before)

    def test_dry_run_writes_nothing(self) -> None:
        source, target, game = self._setup()
        result = dm.deploy(source, target, game_dir=game, dry_run=True)
        self.assertEqual(result["copied"], len(PAYLOAD) - 3)
        self.assertFalse(target.exists())
        self.assertFalse((game / "bin64" / "Winmm.dll").exists())

    def test_game_dir_required_for_shell(self) -> None:
        source, target, _game = self._setup()
        result = dm.deploy(source, target, game_dir=None)
        self.assertIsNone(result["shell"])


class ShellRuntimeTest(unittest.TestCase):
    """The app-local VC++ runtime beside the shell goes into <game>/bin64 too."""

    def _setup(self) -> tuple[Path, Path, Path]:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        source = make_tree(
            root / "Mod",
            {
                "bin64/windows/msvcp140.dll": "crt-msvcp",
                "bin64/windows/vcruntime140.dll": "crt-vcr",
                "bin64/windows/vcruntime140_1.dll": "crt-vcr1",
            },
        )
        game = root / "steamapps" / "common" / "Don't Starve Together"
        (game / "bin64").mkdir(parents=True)
        return source, root / "target", game

    def test_runtime_beside_shell_goes_to_game_bin64(self) -> None:
        source, target, game = self._setup()

        result = dm.deploy(source, target, game_dir=game)

        self.assertEqual(
            result["runtime"],
            ["msvcp140.dll", "vcruntime140.dll", "vcruntime140_1.dll"],
        )
        expected = {
            "msvcp140.dll": "crt-msvcp",
            "vcruntime140.dll": "crt-vcr",
            "vcruntime140_1.dll": "crt-vcr1",
        }
        for name, body in expected.items():
            self.assertEqual((game / "bin64" / name).read_text(), body)
        self.assertTrue((game / "bin64" / "Winmm.dll").is_file())

    def test_no_shell_skips_runtime(self) -> None:
        source, target, game = self._setup()

        result = dm.deploy(source, target, game_dir=game, shell=False)

        self.assertEqual(result["runtime"], [])
        self.assertFalse((game / "bin64" / "msvcp140.dll").exists())

    def test_every_dll_beside_shell_is_copied_like_install_bat(self) -> None:
        source, target, game = self._setup()
        (source / "bin64" / "windows" / "vccorlib140.dll").write_text("crt-extra")

        result = dm.deploy(source, target, game_dir=game)

        self.assertIn("vccorlib140.dll", result["runtime"])
        self.assertEqual((game / "bin64" / "vccorlib140.dll").read_text(), "crt-extra")

    def test_unrelated_dll_beside_shell_is_not_a_runtime(self) -> None:
        source, target, game = self._setup()
        (source / "bin64" / "windows" / "Winmm.pdb").write_text("sym")

        result = dm.deploy(source, target, game_dir=game)

        self.assertNotIn("Winmm.pdb", result["runtime"])


class LegacyLayoutPruneTest(unittest.TestCase):
    def _setup(self) -> tuple[Path, Path, Path]:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        source = make_tree(root / "Mod")
        game = root / "steamapps" / "common" / "Don't Starve Together"
        (game / "bin64").mkdir(parents=True)
        return source, root / "target", game

    def test_legacy_sdk_deps_and_plugin_dir_stale_files_are_pruned(self) -> None:
        source, target, game = self._setup()
        legacy_sdk = target / "sdk"
        legacy_sdk.mkdir(parents=True)
        (legacy_sdk / "sdk_core_vm.dll").write_text("old provider")
        (legacy_sdk / "sdk_core_vm.dll.pkg").write_text("old provider twin")
        deps = target / "deps"
        deps.mkdir(parents=True)
        for name in (
            "dj_backend.dll",
            "dj_backend.dll.pkg",
            "libdj_backend.so",
            "Jolt.dll",
            "Jolt.dll.pkg",
            "libJolt.so",
        ):
            (deps / name).write_text("legacy")
        (deps / "keep.txt").write_text("unrelated")
        pkg = target / "plugins" / "plugin_dummy"
        pkg.mkdir(parents=True)
        for name in ("sdk_old.dll", "sdk_old.dll.pkg", "dj_backend.dll", "Jolt.dll"):
            (pkg / name).write_text("stale")
        (pkg / "plugin_dummy.dll").write_text("old entry")

        result = dm.deploy(source, target, game_dir=game)
        pruned = set(result["pruned"])
        expected = {
            "sdk",
            "sdk/sdk_core_vm.dll",
            "sdk/sdk_core_vm.dll.pkg",
            "deps/dj_backend.dll",
            "deps/dj_backend.dll.pkg",
            "deps/libdj_backend.so",
            "deps/Jolt.dll",
            "deps/Jolt.dll.pkg",
            "deps/libJolt.so",
            "plugins/plugin_dummy/sdk_old.dll",
            "plugins/plugin_dummy/sdk_old.dll.pkg",
            "plugins/plugin_dummy/dj_backend.dll",
            "plugins/plugin_dummy/Jolt.dll",
        }
        self.assertTrue(expected.issubset(pruned), sorted(pruned))
        self.assertFalse(legacy_sdk.exists())
        for name in expected:
            if name == "sdk":
                continue
            self.assertFalse((target / name).exists(), name)
        self.assertEqual((deps / "keep.txt").read_text(), "unrelated")
        self.assertEqual((pkg / "plugin_dummy.dll").read_text(), "plugin")

    def test_retired_source_layout_is_never_copied_and_target_is_pruned(self) -> None:
        source, target, game = self._setup()
        # Incremental Mod/ trees may still carry retired files. They must never
        # reach the target, even when the source still contains them.
        (source / "sdk").mkdir(parents=True, exist_ok=True)
        (source / "sdk" / "sdk_core_vm.dll").write_text("stale provider")
        (source / "deps" / "dj_backend.dll").write_text("stale backend")
        (source / "deps" / "Jolt.dll").write_text("stale jolt")
        (target / "deps").mkdir(parents=True)
        (target / "deps" / "dj_backend.dll").write_text("old target backend")
        (target / "deps" / "Jolt.dll").write_text("old target jolt")
        (target / "deps" / "Jolt.dll.pkg").write_text("old target twin")
        (target / "deps" / "keep.txt").write_text("unrelated")

        result = dm.deploy(source, target, game_dir=game)
        self.assertFalse((target / "sdk").exists())
        self.assertFalse((target / "deps" / "dj_backend.dll").exists())
        self.assertFalse((target / "deps" / "Jolt.dll").exists())
        self.assertFalse((target / "deps" / "Jolt.dll.pkg").exists())
        self.assertEqual((target / "deps" / "keep.txt").read_text(), "unrelated")
        self.assertIn("deps/dj_backend.dll", result["pruned"])
        self.assertIn("deps/Jolt.dll", result["pruned"])

    def test_legacy_sdk_preserves_unknown_user_file(self) -> None:
        source, target, game = self._setup()
        legacy_sdk = target / "sdk"
        legacy_sdk.mkdir(parents=True)
        (legacy_sdk / "sdk_core_vm.dll").write_text("old provider")
        (legacy_sdk / "user_note.txt").write_text("keep me")

        result = dm.deploy(source, target, game_dir=game)
        self.assertIn("sdk/sdk_core_vm.dll", result["pruned"])
        self.assertNotIn("sdk", result["pruned"])
        self.assertTrue(legacy_sdk.is_dir())
        self.assertEqual((legacy_sdk / "user_note.txt").read_text(), "keep me")
        self.assertFalse((legacy_sdk / "sdk_core_vm.dll").exists())

    def test_empty_legacy_sdk_is_removed(self) -> None:
        source, target, game = self._setup()
        legacy_sdk = target / "sdk"
        legacy_sdk.mkdir(parents=True)
        (legacy_sdk / "sdk_fps_render.dll.pkg").write_text("old provider")

        result = dm.deploy(source, target, game_dir=game)
        self.assertEqual(
            sorted(result["pruned"]),
            ["sdk", "sdk/sdk_fps_render.dll.pkg"],
        )
        self.assertFalse(legacy_sdk.exists())

    def test_linked_plugin_dir_is_never_traversed_or_pruned(self) -> None:
        source, target, game = self._setup()
        outside = target.parent / "outside_plugin"
        outside.mkdir(parents=True)
        (outside / "outside_keep.dll").write_text("outside")
        link = target / "plugins" / "plugin_link"
        self.assertTrue(make_dir_link(link, outside))
        self.addCleanup(remove_dir_link, link)

        result = dm.deploy(source, target, game_dir=game)
        self.assertNotIn("plugins/plugin_link", result["pruned"])
        self.assertTrue((outside / "outside_keep.dll").is_file())
        self.assertEqual((outside / "outside_keep.dll").read_text(), "outside")

    def test_linked_sdk_and_deps_are_never_traversed(self) -> None:
        source, target, game = self._setup()
        outside_sdk = target.parent / "outside_sdk"
        outside_sdk.mkdir(parents=True)
        (outside_sdk / "sdk_core_vm.dll").write_text("outside")
        outside_dep = target.parent / "outside_dep"
        outside_dep.mkdir(parents=True)
        (outside_dep / "dj_backend.dll").write_text("outside dep")
        sdk_link = target / "sdk"
        dep_link = target / "deps" / "dj_backend.dll"
        self.assertTrue(make_dir_link(sdk_link, outside_sdk))
        self.assertTrue(make_dir_link(dep_link, outside_dep))
        self.addCleanup(remove_dir_link, sdk_link)
        self.addCleanup(remove_dir_link, dep_link)

        result = dm.deploy(source, target, game_dir=game)
        self.assertNotIn("sdk", result["pruned"])
        self.assertNotIn("sdk/sdk_core_vm.dll", result["pruned"])
        self.assertNotIn("deps/dj_backend.dll", result["pruned"])
        self.assertEqual((outside_sdk / "sdk_core_vm.dll").read_text(), "outside")
        self.assertEqual((outside_dep / "dj_backend.dll").read_text(), "outside dep")

    def test_packaged_plugin_twin_is_not_pruned_as_stale(self) -> None:
        source, target, game = self._setup()
        suffix = dm.platform_module_suffix()
        module_name = "plugin_dummy" + suffix
        (source / "plugins" / "plugin_dummy" / module_name).write_text("platform module")
        pkg = target / "plugins" / "plugin_dummy"
        pkg.mkdir(parents=True)
        (pkg / (module_name + ".pkg")).write_text("old twin")
        (pkg / ("sdk_removed" + suffix)).write_text("stale provider")

        result = dm.deploy(source, target, game_dir=game)
        self.assertTrue(result["packaged"])
        self.assertEqual(
            result["pruned"], ["plugins/plugin_dummy/sdk_removed" + suffix]
        )
        self.assertTrue((pkg / module_name).is_file())
        self.assertEqual((pkg / module_name).read_text(), "platform module")
        self.assertEqual((pkg / (module_name + ".pkg")).read_text(), "platform module")
        self.assertFalse((pkg / ("sdk_removed" + suffix)).exists())

    def test_packaged_allows_both_twin_kinds_and_prunes_unshipped(self) -> None:
        source, target, game = self._setup()
        suffix = dm.platform_module_suffix()
        module_name = "plugin_dummy" + suffix
        (source / "plugins" / "plugin_dummy" / module_name).write_text("platform module")
        pkg = target / "plugins" / "plugin_dummy"
        pkg.mkdir(parents=True)
        (pkg / (module_name + ".pkg")).write_text("old platform twin")
        (pkg / ("ghost" + suffix + ".pkg")).write_text("stale ghost platform")
        (pkg / "ghost_published.dll.pkg").write_text("stale ghost published")

        result = dm.deploy(source, target, game_dir=game)
        self.assertTrue(result["packaged"])
        self.assertEqual(
            sorted(result["pruned"]),
            sorted(
                [
                    "plugins/plugin_dummy/ghost" + suffix + ".pkg",
                    "plugins/plugin_dummy/ghost_published.dll.pkg",
                ]
            ),
        )
        self.assertEqual((pkg / module_name).read_text(), "platform module")
        self.assertEqual((pkg / (module_name + ".pkg")).read_text(), "platform module")
        if suffix == ".dll":
            # On Windows the platform-suffix twin and the published_name twin coincide.
            self.assertEqual((pkg / "plugin_dummy.dll").read_text(), "platform module")
            self.assertEqual((pkg / "plugin_dummy.dll.pkg").read_text(), "platform module")
        else:
            self.assertEqual((pkg / "plugin_dummy.dll").read_text(), "plugin")
            self.assertEqual((pkg / "plugin_dummy.dll.pkg").read_text(), "plugin")
        self.assertFalse((pkg / ("ghost" + suffix + ".pkg")).exists())
        self.assertFalse((pkg / "ghost_published.dll.pkg").exists())

    def test_platform_suffix_twin_is_written_and_kept_even_for_foreign_suffix(self) -> None:
        # Runs the Linux (.so) branch on every host: the source ships a .so
        # module, the target already carries its stale .so.pkg twin plus a stale
        # unshipped twin. Deploy must rewrite the platform twin to the new bytes
        # and prune only the unshipped one.
        source, target, game = self._setup()
        (source / "plugins" / "plugin_dummy" / "plugin_dummy.so").write_text("linux plugin")
        pkg = target / "plugins" / "plugin_dummy"
        pkg.mkdir(parents=True)
        (pkg / "plugin_dummy.so.pkg").write_text("old Linux twin")
        (pkg / "plugin_dummy.dll.pkg").write_text("old published twin")
        (pkg / "ghost.so.pkg").write_text("stale ghost")

        with unittest.mock.patch.object(dm, "platform_module_suffix", return_value=".so"):
            result = dm.deploy(source, target, game_dir=game)

        self.assertTrue(result["packaged"])
        self.assertEqual((pkg / "plugin_dummy.so").read_text(), "linux plugin")
        self.assertEqual((pkg / "plugin_dummy.so.pkg").read_text(), "linux plugin")
        self.assertEqual((pkg / "plugin_dummy.dll").read_text(), "plugin")
        self.assertEqual((pkg / "plugin_dummy.dll.pkg").read_text(), "plugin")
        self.assertEqual(
            result["pruned"], ["plugins/plugin_dummy/ghost.so.pkg"]
        )
        self.assertFalse((pkg / "ghost.so.pkg").exists())

    def test_published_dll_twin_updated_even_for_linux_suffix(self) -> None:
        # On Linux the published .dll.pkg twin is still written from the .dll
        # source and must not be pruned once the tree is packaged.
        source, target, game = self._setup()
        (source / "plugins" / "plugin_dummy" / "plugin_dummy.so").write_text("linux plugin")
        pkg = target / "plugins" / "plugin_dummy"
        pkg.mkdir(parents=True)
        (pkg / "plugin_dummy.so.pkg").write_text("linux plugin")
        (pkg / "plugin_dummy.dll.pkg").write_text("stale published twin")
        (pkg / "unshipped.dll.pkg").write_text("stale ghost")

        with unittest.mock.patch.object(dm, "platform_module_suffix", return_value=".so"):
            result = dm.deploy(source, target, game_dir=game)

        self.assertEqual((pkg / "plugin_dummy.dll.pkg").read_text(), "plugin")
        self.assertEqual(
            result["pruned"], ["plugins/plugin_dummy/unshipped.dll.pkg"]
        )
        self.assertFalse((pkg / "unshipped.dll.pkg").exists())

    def test_unpackaged_deploy_prunes_stale_pkg_twins(self) -> None:
        source, target, game = self._setup()
        foreign = ".dll" if dm.platform_module_suffix() != ".dll" else ".so"
        pkg = target / "plugins" / "plugin_dummy"
        pkg.mkdir(parents=True)
        stale = pkg / ("plugin_dummy" + foreign + ".pkg")
        stale.write_text("stale")

        result = dm.deploy(source, target, game_dir=game)
        self.assertFalse(result["packaged"])
        self.assertIn(
            "plugins/plugin_dummy/" + stale.name, result["pruned"]
        )
        self.assertFalse(stale.exists())


class LinkSafetyTest(unittest.TestCase):
    def _setup(self) -> tuple[Path, Path, Path]:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        source = make_tree(root / "Mod")
        game = root / "steamapps" / "common" / "Don't Starve Together"
        (game / "bin64").mkdir(parents=True)
        return source, root / "target", game

    def test_linked_plugins_root_is_refused_before_any_write_or_prune(self) -> None:
        source, target, game = self._setup()
        outside = target.parent / "outside_plugins"
        stale = outside / "plugin_network_sim"
        stale.mkdir(parents=True)
        (stale / "plugin_network_sim.dll.pkg").write_text("outside stale")
        link = target / "plugins"
        self.assertTrue(make_dir_link(link, outside))
        self.addCleanup(remove_dir_link, link)

        with self.assertRaises(RuntimeError):
            dm.deploy(source, target, game_dir=game)

        self.assertEqual(
            snapshot(outside),
            {"plugin_network_sim/plugin_network_sim.dll.pkg": "outside stale"},
        )
        self.assertFalse((target / "modinfo.lua").exists())

    def test_linked_deps_root_is_refused_before_any_write_or_prune(self) -> None:
        source, target, game = self._setup()
        outside = target.parent / "outside_deps"
        outside.mkdir(parents=True)
        (outside / "dj_backend.dll").write_text("outside dep")
        link = target / "deps"
        self.assertTrue(make_dir_link(link, outside))
        self.addCleanup(remove_dir_link, link)

        with self.assertRaises(RuntimeError):
            dm.deploy(source, target, game_dir=game)

        self.assertEqual((outside / "dj_backend.dll").read_text(), "outside dep")
        self.assertFalse((target / "modinfo.lua").exists())

    def test_linked_shipped_plugin_package_is_refused(self) -> None:
        source, target, game = self._setup()
        outside = target.parent / "outside_package"
        outside.mkdir(parents=True)
        (outside / "plugin_dummy.dll").write_text("outside plugin")
        link = target / "plugins" / "plugin_dummy"
        self.assertTrue(make_dir_link(link, outside))
        self.addCleanup(remove_dir_link, link)

        with self.assertRaises(RuntimeError):
            dm.deploy(source, target, game_dir=game)

        self.assertEqual((outside / "plugin_dummy.dll").read_text(), "outside plugin")
        self.assertFalse((target / "modinfo.lua").exists())


class CliTargetLinkTest(unittest.TestCase):
    def _setup(self) -> tuple[Path, Path, Path]:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        source = make_tree(root / "Mod")
        outside = root / "outside"
        (outside / "plugins").mkdir(parents=True)
        (outside / "modinfo.lua").write_text("keep")
        (outside / "plugins" / "keep.txt").write_text("keep")
        return source, outside, root / "linked_target"

    def test_cli_target_junction_is_rejected_and_outside_untouched(self) -> None:
        source, outside, linked_target = self._setup()
        self.assertTrue(make_dir_link(linked_target, outside))
        self.addCleanup(remove_dir_link, linked_target)

        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = dm.main(
                ["--source", str(source), "--target", str(linked_target), "--no-shell"]
            )

        self.assertEqual(code, 1)
        self.assertEqual(snapshot(outside), {"modinfo.lua": "keep", "plugins/keep.txt": "keep"})

    def test_resolve_target_keeps_linked_workshop_item(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            steamapps = root / "steamapps"
            game = steamapps / "common" / "Don't Starve Together"
            (game / "bin64").mkdir(parents=True)
            outside = root / "outside_workshop"
            outside.mkdir()
            item = steamapps / "workshop" / "content" / dm.APP_ID / dm.WORKSHOP_ITEM
            self.assertTrue(make_dir_link(item, outside))
            self.addCleanup(remove_dir_link, item)

            target, reason = dm.resolve_target(None, game, "DontStarveLuaJit2")
            self.assertEqual(target, item)
            self.assertEqual(reason, "workshop item")
            with self.assertRaises(RuntimeError):
                dm.deploy(make_tree(root / "Mod"), target, shell=False)
            self.assertEqual(list(outside.iterdir()), [])


class SkipRuleTest(unittest.TestCase):
    def test_runtime_and_link_artifacts_skipped(self) -> None:
        for rel in (
            "plugins/.ds_plugin_update.lock",
            "plugins/update_pending/x.dll",
            "Injector.lib",
            "build.log",
            "Injector.dll.ds_materialize_tmp_1_0",
            "sdk/sdk_core_vm.dll",
            "sdk/sdk_physics_jolt.so.pkg",
            "deps/dj_backend.dll",
            "deps/dj_backend.dll.pkg",
            "deps/libdj_backend.so",
            "deps/Jolt.dll",
            "deps/jolt.dll.pkg",
            "deps/libJolt.so.pkg",
        ):
            self.assertTrue(dm._skip(Path(rel)), rel)

    def test_payload_files_kept(self) -> None:
        for rel in (
            "modinfo.lua",
            "Injector.dll",
            "Injector.pdb",
            "deps/lua51DS.dll",
            "plugins/plugin_physics_jolt/dj_backend.dll",
            "plugins/plugin_physics_jolt/Jolt.dll.pkg",
        ):
            self.assertFalse(dm._skip(Path(rel)), rel)


if __name__ == "__main__":
    unittest.main()
