#!/usr/bin/env python3
"""Unit tests for the game test harness helpers — no game required.

Run directly (``python tests/harness/test_harness_unit.py``) or via CTest
``harness_unit`` (which sets ``PYTHONPATH`` to the ``tests`` directory).
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parents[1]
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from harness import network  # noqa: E402
from harness.executor import dedicated_executor, run_dedicated_case  # noqa: E402
from harness.game_dir import (  # noqa: E402
    SERVER_EXE_RELATIVE,
    find_client_exe,
    find_server_exe,
)
from harness.inject_env import _copy_if_different, stage_inject_shell  # noqa: E402
from harness.logs import LogWatcher  # noqa: E402
from harness.mods import injected_mod  # noqa: E402
from harness.skip import SKIP_EXIT, map_exit  # noqa: E402


class SkipExitTest(unittest.TestCase):
    def test_skip_reporting(self) -> None:
        for env, expected in (
            ({}, 0),
            ({"DS_CTEST_REPORT_SKIP": "1"}, 77),
            ({"DS_CTEST_REPORT_SKIP": "1", "DS_REQUIRE_GAME": "1"}, 1),
        ):
            with self.subTest(env=env), mock.patch.dict(os.environ, env, clear=True):
                self.assertEqual(map_exit(SKIP_EXIT), expected)
                self.assertEqual(map_exit(1), 1)


class InjectedModTest(unittest.TestCase):
    def test_injected_mod_copies_and_cleans(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            game_dir = Path(tmp)
            src = game_dir / "repo_fixture"
            src.mkdir()
            (src / "modinfo.lua").write_text('name = "fixture"\n', encoding="utf-8")
            (src / "modmain.lua").write_text("print('hi')\n", encoding="utf-8")

            sibling = game_dir / "mods" / "keep_me"
            sibling.mkdir(parents=True)
            (sibling / "x.lua").write_text("return 1\n", encoding="utf-8")

            dest = game_dir / "mods" / "fixture_mod"
            with injected_mod(game_dir, src, "fixture_mod") as injected:
                self.assertEqual(injected, dest)
                self.assertTrue((dest / "modinfo.lua").is_file())
                self.assertTrue((dest / "modmain.lua").is_file())

            self.assertFalse(dest.exists(), "injected mod folder must be removed on exit")
            self.assertTrue((sibling / "x.lua").is_file(), "sibling mods must survive")


class GameBinarySelectionTest(unittest.TestCase):
    """macOS bundles come in three states and only one rule is safe for all of them.

    After ``install_macos.sh`` the real renderer is ``<name>_1`` and the plain name is a ~322 B
    launcher shim; a Steam update restores the plain name to a FRESH image and leaves our renamed
    ``_1`` behind. The shim is rejected by size, so the plain name must come first or the harness
    silently runs the previous build.
    """

    CLIENT = ("dontstarve_steam", "dontstarve_steam_1")
    SERVER = (
        "dontstarve_dedicated_server_nullrenderer",
        "dontstarve_dedicated_server_nullrenderer_1",
    )

    @staticmethod
    def _shim(path: Path) -> None:
        path.write_text("#!/bin/bash\nexec ./x_1 \"$@\"\n", encoding="utf-8")

    @staticmethod
    def _renderer(path: Path) -> None:
        with open(path, "wb") as handle:
            handle.truncate(2_000_000)  # well above the 1 MB real-binary floor

    def test_macos_bundle_states(self) -> None:
        cases = {
            "installed": (self._shim, self._renderer, 1),
            "uninstalled": (self._renderer, None, 0),
            "steam-update": (self._renderer, self._renderer, 0),
        }
        for state, (plain, underscore, expected) in cases.items():
            with self.subTest(state=state), tempfile.TemporaryDirectory() as tmp:
                macos = Path(tmp) / "MacOS"
                macos.mkdir()
                for base in (self.CLIENT, self.SERVER):
                    plain(macos / base[0])
                    if underscore is not None:
                        underscore(macos / base[1])
                client = find_client_exe(Path(tmp))
                server = find_server_exe(Path(tmp))
                self.assertIsNotNone(client, state)
                self.assertIsNotNone(server, state)
                self.assertEqual(client.name, self.CLIENT[expected], state)
                self.assertEqual(server.name, self.SERVER[expected], state)


class DedicatedExecutorTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.game = self.root / "game"
        self.exe = self.game / SERVER_EXE_RELATIVE[0]
        self.exe.parent.mkdir(parents=True)
        self.exe.touch()
        resolve = mock.patch("harness.executor.resolve_game_dir", return_value=self.game)
        resolve.start()
        self.addCleanup(resolve.stop)
        port = mock.patch("harness.executor.free_udp_port", return_value=12000)
        port.start()
        self.addCleanup(port.stop)

    def test_missing_game_uses_existing_skip_policy(self) -> None:
        self.exe.unlink()

        def run() -> int:
            with dedicated_executor("test"):
                self.fail("the case must not run without the server")

        for env, expected in (
            ({}, 0),
            ({"DS_CTEST_REPORT_SKIP": "1"}, 77),
            ({"DS_REQUIRE_GAME": "1", "DS_CTEST_REPORT_SKIP": "1"}, 1),
        ):
            with self.subTest(env=env), mock.patch.dict(os.environ, env, clear=True):
                self.assertEqual(run_dedicated_case(run), expected)

    def test_missing_injector_is_a_failure_with_game_installed(self) -> None:
        def run() -> int:
            with dedicated_executor("test") as executor, executor.server():
                self.fail("the case must not run without an injector")

        with mock.patch("harness.executor.stage_inject_shell", return_value=False):
            self.assertEqual(run_dedicated_case(run), 1)

    def test_reboot_preserves_saves_and_reports_expected_exit(self) -> None:
        popen = subprocess.Popen
        programs = iter((
            "import sys; sys.stdin.readline(); print('shutdown complete')",
            "import sys; sys.exit(19)",
        ))

        def launch(command, **kwargs):
            # The executor canonicalises the binary path; macOS resolves /var -> /private/var,
            # so compare resolved forms instead of the raw temp spelling.
            self.assertEqual(Path(command[0]).resolve(), Path(self.exe).resolve())
            return popen([sys.executable, "-c", next(programs)], **kwargs)

        with mock.patch("harness.executor.stage_inject_shell", return_value=True) as stage, \
                mock.patch("harness.launch.build_inject_env", return_value={}), \
                mock.patch("harness.launch.subprocess.Popen", side_effect=launch):
            with dedicated_executor("test", game_dir=self.game) as executor:
                save = executor.shard_log.parent / "save"
                save.mkdir()
                server_ini = save.parent / "server.ini"
                self.assertIn("server_port = 12000", server_ini.read_text(encoding="utf-8"))
                with executor.server() as first:
                    executor.shard_log.write_text("old boot\n", encoding="ascii")
                self.assertEqual(first.exit_code(), 0)
                self.assertTrue(first.logs.contains("shutdown complete"))
                self.assertTrue(first.logs.contains("old boot"))

                with executor.server() as second:
                    self.assertTrue(save.exists())
                    self.assertEqual(second.proc.wait(timeout=5), 19)
                self.assertEqual(second.exit_code(), 19)
                self.assertFalse(second.logs.contains("old boot"))

            stage.assert_called_once()
            self.assertFalse(executor.work_dir.exists())

    def test_failed_launch_restores_mod_and_removes_work_tree(self) -> None:
        src = self.root / "fixture"
        src.mkdir()
        (src / "modinfo.lua").write_text("fixture", encoding="ascii")
        mod = self.game / "mods" / "probe"
        mod.mkdir(parents=True)
        (mod / "original").write_text("installed", encoding="ascii")

        with mock.patch("harness.executor.stage_inject_shell", return_value=True), \
                mock.patch("harness.launch.build_inject_env", return_value={}), \
                mock.patch("harness.launch.subprocess.Popen", side_effect=OSError("spawn failed")):
            with self.assertRaisesRegex(OSError, "spawn failed"):
                with dedicated_executor("test") as executor:
                    executor.install_mod(src, "probe")
                    self.assertTrue((mod / "modinfo.lua").is_file())
                    with executor.server():
                        self.fail("the server must not be yielded on spawn failure")

        self.assertEqual(list(mod.iterdir()), [mod / "original"])
        self.assertFalse(executor.work_dir.exists())


class ClientExecutorTest(unittest.TestCase):
    def test_batch_isolates_clients_and_spaces_launches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            game = Path(tmp)
            (game / "bin64").mkdir()
            appid = game / "bin64" / "steam_appid.txt"
            env = {"STRESS_CONNECT_IP": "127.0.0.1", "STRESS_CONNECT_PORT": "11000"}
            launch_events = []
            clients = []
            roots = []

            def start(game_dir, mods, extra_env, *, persist_root, name, configure_injector):
                self.assertEqual((game_dir, mods, extra_env), (game, "stress_test_bot", env))
                self.assertFalse(configure_injector)
                self.assertTrue(persist_root.is_dir())
                self.assertTrue(appid.is_file())
                launch_events.append(name)
                roots.append(persist_root)
                client = mock.Mock()
                clients.append(client)
                return client

            def pause(interval):
                launch_events.append(interval)

            with mock.patch.object(network, "start_client", side_effect=start), \
                    mock.patch.object(network.time, "sleep", side_effect=pause), \
                    ExitStack() as cleanup:
                executor = network.ClientExecutor(game, cleanup)
                self.assertEqual(executor.start_clients(
                    2, "stress_test_bot", env, interval=3, configure_injector=False,
                ), clients)
                self.assertEqual(launch_events, ["client-1", 3, "client-2"])
                self.assertEqual(len(set(roots)), 2)
                for client in clients:
                    client.stop.assert_not_called()

            for client in clients:
                client.stop.assert_called_once_with(timeout=0)
            self.assertFalse(any(root.parent.exists() for root in roots))
            self.assertFalse(appid.exists())

    def test_failed_batch_rolls_back_before_executor_exit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            game = Path(tmp)
            (game / "bin64").mkdir()
            first = mock.Mock()
            with mock.patch.object(network, "start_client",
                                   side_effect=[first, OSError("second spawn failed")]) as launch, \
                    ExitStack() as cleanup:
                executor = network.ClientExecutor(game, cleanup)
                with self.assertRaisesRegex(OSError, "second spawn failed"):
                    executor.start_clients(3, "stress_test_bot")
                first.stop.assert_called_once_with(timeout=0)
                self.assertEqual(launch.call_count, 2)
                self.assertFalse(launch.call_args.kwargs["persist_root"].parent.exists())
                self.assertFalse((game / "bin64" / "steam_appid.txt").exists())

    def test_failed_client_launch_stops_dedicated_before_restoring_fixtures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            game = Path(tmp) / "game"
            (game / "bin64").mkdir(parents=True)
            appid = game / "bin64" / "steam_appid.txt"
            probe = game / "mods" / "plugin_lc_probe"
            probe.mkdir(parents=True)
            original = probe / "original"
            original.touch()
            bot = game / "mods" / "stress_test_bot"
            server = mock.Mock()
            persist_roots = []

            def start(game_dir, cluster, persist):
                self.assertEqual(game_dir, game)
                self.assertEqual(cluster, "Loopback")
                self.assertTrue((persist / "DoNotStarveTogether/Loopback/Master/server.ini").is_file())
                persist_roots.append(persist)
                return server

            def stop(**_):
                self.assertTrue(persist_roots[0].is_dir())
                self.assertTrue(appid.is_file())
                self.assertTrue((probe / "modinfo.lua").is_file())
                self.assertTrue((bot / "modinfo.lua").is_file())

            server.stop.side_effect = stop
            with mock.patch.object(network, "stage_inject_shell", return_value=True), \
                    mock.patch.object(network, "free_udp_port", return_value=11000), \
                    mock.patch.object(network, "start_dedicated", side_effect=start), \
                    mock.patch.object(network, "start_client", side_effect=OSError("spawn failed")):
                with self.assertRaisesRegex(OSError, "spawn failed"):
                    with network.client_executor(game, loopback=True) as executor:
                        _, port = executor.start_local_server("Loopback")
                        self.assertEqual(port, 11000)
                        executor.client("plugin_lc_probe;stress_test_bot", {})

            server.stop.assert_called_once_with(graceful_lua="c_shutdown(true)")
            self.assertEqual(list(probe.iterdir()), [original])
            self.assertFalse(bot.exists())
            self.assertFalse(appid.exists())
            self.assertFalse(persist_roots[0].exists())


class ShellRefreshTest(unittest.TestCase):
    def test_copy_if_different_skips_identical(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src.bin"
            dst = Path(tmp) / "dst.bin"
            src.write_bytes(b"shell-v1")
            dst.write_bytes(b"shell-v1")
            os.utime(dst, (1_600_000_000, 1_600_000_000))

            self.assertFalse(_copy_if_different(src, dst))
            self.assertEqual(int(dst.stat().st_mtime), 1_600_000_000)

    def test_copy_if_different_refreshes_stale(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src.bin"
            dst = Path(tmp) / "nested" / "dst.bin"
            src.write_bytes(b"shell-v2")
            dst.parent.mkdir()
            dst.write_bytes(b"shell-v1")

            self.assertTrue(_copy_if_different(src, dst))
            self.assertEqual(dst.read_bytes(), b"shell-v2")

    def test_copy_if_different_installs_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src.bin"
            dst = Path(tmp) / "dst.bin"
            src.write_bytes(b"shell-v1")
            self.assertTrue(_copy_if_different(src, dst))
            self.assertEqual(dst.read_bytes(), b"shell-v1")

    @unittest.skipUnless(sys.platform.startswith("linux"), "POSIX stub staging")
    def test_stage_refreshes_stale_game_shell(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            root = tmp / "repo"
            pkg = root / "Mod" / "bin64" / "linux" / "lib64"
            pkg.mkdir(parents=True)
            (pkg / "libInjector.so").write_bytes(b"stub-v2")
            game = tmp / "game"
            env = {
                "REPO_ROOT": str(root),
                "DS_LUAJIT_INJECTOR": "",
                "DS_LUAJIT_INJECTOR_DIR": "",
            }
            with mock.patch.dict(os.environ, env):
                self.assertTrue(stage_inject_shell(game))
                dst = game / "bin64" / "lib64" / "libInjector.so"
                self.assertEqual(dst.read_bytes(), b"stub-v2")

                # Identical content: the staged shell is left untouched.
                os.utime(dst, (1_600_000_000, 1_600_000_000))
                self.assertTrue(stage_inject_shell(game))
                self.assertEqual(int(dst.stat().st_mtime), 1_600_000_000)

                # A game-dir shell from an older build is replaced.
                dst.write_bytes(b"stub-v1")
                self.assertTrue(stage_inject_shell(game))
                self.assertEqual(dst.read_bytes(), b"stub-v2")

    @unittest.skipUnless(sys.platform.startswith("linux"), "POSIX stub staging")
    def test_stage_reports_missing_shell(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            root = tmp / "repo"
            root.mkdir()
            env = {
                "REPO_ROOT": str(root),
                "DS_LUAJIT_INJECTOR": "",
                "DS_LUAJIT_INJECTOR_DIR": "",
            }
            with mock.patch.dict(os.environ, env):
                self.assertFalse(stage_inject_shell(tmp / "game"))

    @unittest.skipUnless(sys.platform.startswith("linux"), "POSIX stub staging")
    def test_scoped_staging_restores_shell_and_stale_module(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pkg = root / "Mod" / "bin64" / "linux" / "lib64"
            pkg.mkdir(parents=True)
            (pkg / "libInjector.so").write_bytes(b"stub")
            game = root / "game"
            shell = game / "bin64" / "lib64" / "libInjector.so"
            shell.parent.mkdir(parents=True)
            shell.write_bytes(b"original shell")
            stale = game / "bin64" / "libInjector.so"
            stale.write_bytes(b"original module")

            env = {"REPO_ROOT": str(root), "DS_LUAJIT_INJECTOR": "", "DS_LUAJIT_INJECTOR_DIR": ""}
            with mock.patch.dict(os.environ, env), ExitStack() as restore:
                self.assertTrue(stage_inject_shell(game, restore=restore))
                self.assertEqual(shell.read_bytes(), b"stub")
                self.assertFalse(stale.exists())

            self.assertEqual(shell.read_bytes(), b"original shell")
            self.assertEqual(stale.read_bytes(), b"original module")


class LogWatcherTest(unittest.TestCase):
    def test_log_watcher_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "server_log.txt"
            log_path.write_text("", encoding="utf-8")
            watcher = LogWatcher()
            watcher.watch_file(log_path)

            with log_path.open("a", encoding="utf-8") as handle:
                handle.write("hello TOKEN_A\n")

            line = watcher.wait_any(["TOKEN_A"], 2.0)
            self.assertIsNotNone(line, f"TOKEN_A not seen; lines={watcher.lines}")
            assert line is not None
            self.assertIn("TOKEN_A", line)

    def test_log_watcher_stdout(self) -> None:
        proc = subprocess.Popen(
            [sys.executable, "-c", "print('hello TOKEN_B')"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        try:
            watcher = LogWatcher()
            watcher.attach_stdout(proc)
            line = watcher.wait_any(["TOKEN_B"], 5.0)
            self.assertIsNotNone(line, f"TOKEN_B not seen; lines={watcher.lines}")
            assert line is not None
            self.assertIn("TOKEN_B", line)
        finally:
            if proc.stdout is not None:
                proc.stdout.close()
            proc.wait(timeout=10)

    def test_log_watcher_file_or_stdout(self) -> None:
        """A match found only in a watched file must satisfy wait_any."""
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "server_log.txt"
            log_path.write_text("", encoding="utf-8")
            proc = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(2)"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
            try:
                watcher = LogWatcher()
                watcher.attach_stdout(proc)
                watcher.watch_file(log_path)

                with log_path.open("a", encoding="utf-8") as handle:
                    handle.write("noise then TOKEN_C\n")

                line = watcher.wait_any(["TOKEN_C"], 2.0)
                self.assertIsNotNone(line, f"TOKEN_C not seen; lines={watcher.lines}")
                assert line is not None
                self.assertIn("TOKEN_C", line)
                self.assertFalse(watcher.contains("TOKEN_B"))
            finally:
                if proc.stdout is not None:
                    proc.stdout.close()
                proc.kill()
                proc.wait(timeout=10)


if __name__ == "__main__":
    unittest.main()
