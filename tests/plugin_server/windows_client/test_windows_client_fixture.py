#!/usr/bin/env python3
"""Offline regression tests for the Windows private DST client fixture.

No game, Steam, WSL or VM is started. Run directly or with unittest:
    python tests/plugin_server/windows_client/test_windows_client_fixture.py
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import run_windows_client as w  # noqa: E402


def make_private_game(root: Path) -> Path:
    game = root / "game"
    (game / "bin64").mkdir(parents=True)
    (game / "version.txt").write_text("768999\n", encoding="utf-8")
    for name in ("dontstarve_steam_x64.exe", "Winmm.dll", "steam_api64.dll"):
        (game / "bin64" / name).write_bytes(b"fixture")
    workshop = game / "mods" / "workshop-3444078585"
    (workshop / "plugins" / "plugin_core_vm").mkdir(parents=True)
    (workshop / "Injector.dll").write_bytes(b"injector")
    (workshop / "plugins" / "plugin_core_vm" / "plugin_core_vm.dll").write_bytes(b"vm")
    return game


class PathIsolationTest(unittest.TestCase):
    def test_rejects_real_temp_root_repo_and_klei_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            game = make_private_game(root)
            cases = [
                Path(tempfile.gettempdir()),
                w.REPO_ROOT / "private-game",
                Path.home() / "Documents" / "Klei" / "DoNotStarveTogether" / "x",
            ]
            for bad in cases:
                with self.subTest(path=bad):
                    with self.assertRaises(w.FixtureError):
                        w.validate_private_roots(bad, game)
            with self.assertRaises(w.FixtureError):
                w.validate_private_roots(game / "work-inside-game", game)

    def test_refuses_reparse_point_in_path_chain(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            link = Path(tmp) / "linked"
            link.mkdir()
            with mock.patch.object(w, "_is_reparse", side_effect=lambda p: Path(p) == link):
                with self.assertRaises(w.FixtureError):
                    w._assert_no_reparse_chain(link / "child", "test")

    def test_refuses_hardlink_write_through(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source.txt"
            source.write_bytes(b"keep")
            linked = root / "linked.txt"
            try:
                os.link(source, linked)
            except OSError as exc:
                self.skipTest(f"hardlinks unavailable: {exc}")
            with self.assertRaises(w.FixtureError):
                w._write_fresh_file(linked, b"new", label="hardlink")
            self.assertEqual(source.read_bytes(), b"keep")
            self.assertEqual(linked.read_bytes(), b"keep")


class ArgumentAndModeTest(unittest.TestCase):
    def test_connect_and_timeout_validation(self) -> None:
        self.assertEqual(w.validate_connect("192.0.2.10", 11000), ("192.0.2.10", 11000))
        for ip in ("", "0.0.0.0", "224.0.0.1", "255.255.255.255", "not-an-ip", "2001:db8::1"):
            with self.subTest(ip=ip), self.assertRaises(w.FixtureError):
                w.validate_connect(ip, 11000)
        for port in (0, 65536, -1):
            with self.subTest(port=port), self.assertRaises(w.FixtureError):
                w.validate_connect("192.0.2.10", port)
        self.assertEqual(w.validate_timeout(1800), 1800)
        for value in (0, -1, float("nan"), 1800.1):
            with self.subTest(timeout=value), self.assertRaises(w.FixtureError):
                w.validate_timeout(value)

    def test_default_mode_is_prepare_and_launch_requires_release_file(self) -> None:
        args = w.build_parser().parse_args([
            "--work-root", "C:/tmp/work", "--game", "C:/tmp/game",
            "--connect-ip", "192.0.2.10", "--connect-port", "11000",
        ])
        self.assertEqual(args.mode, "prepare")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            game = make_private_game(root)
            with mock.patch.object(w.subprocess, "Popen", side_effect=AssertionError("must not launch")):
                code = w.main([
                    "--work-root", str(root / "work"), "--game", str(game),
                    "--connect-ip", "192.0.2.10", "--connect-port", "11000",
                ])
                self.assertEqual(code, 0)
                code = w.main([
                    "--work-root", str(root / "work2"), "--game", str(game),
                    "--connect-ip", "192.0.2.10", "--connect-port", "11000",
                    "--mode", "launch",
                ])
                self.assertEqual(code, 2)


class PrepareTest(unittest.TestCase):
    def test_prepare_stages_private_fixtures_without_launching(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            game = make_private_game(root)
            work = root / "work"
            bundle = w.prepare_workspace(work, game, "192.0.2.10", 11000, timeout=1800)
            prepared = bundle["prepared"]
            attempt = Path(prepared["attempt_root"])
            self.assertTrue(attempt.is_dir())
            self.assertEqual(prepared["game_version"], "768999")
            self.assertEqual(prepared["direct_connect"], {"ip": "192.0.2.10", "port": 11000, "password": ""})
            self.assertTrue((attempt / "prepared.json").is_file())

            appid = game / "bin64" / "steam_appid.txt"
            self.assertEqual(appid.read_text(encoding="ascii"), "322330\n")
            self.assertEqual(os.stat(appid).st_nlink, 1)

            bot_params = (game / "mods" / "stress_test_bot" / "test_params.lua").read_text(encoding="utf-8")
            for expected in (
                '["STRESS_LAN_OFFLINE"] = "1",',
                '["STRESS_CONNECT_IP"] = "192.0.2.10",',
                '["STRESS_CONNECT_PORT"] = "11000",',
                '["STRESS_SKIP_MOD_WARNING"] = "1",',
                '["STRESS_CHARACTER"] = "wilson",',
            ):
                self.assertIn(expected, bot_params)
            probe_params = (game / "mods" / "plugin_lc_probe" / "test_params.lua").read_text(encoding="utf-8")
            self.assertIn("env.TEST_PARAMS = {", probe_params)

            probe_main = (game / "mods" / "plugin_lc_probe" / "modmain.lua").read_text(encoding="utf-8")
            self.assertIn("LC_LOCAL_USERID", probe_main)
            source_main = (w.REPO_ROOT / "tests" / "plugin_client" / "probe_mod" / "modmain.lua").read_text(encoding="utf-8")
            self.assertNotIn("LC_LOCAL_USERID", source_main)
            self.assertFalse((game / "mods" / "service_probe").exists())

            settings = (game / "mods" / "modsettings.lua").read_text(encoding="utf-8")
            for folder in ("workshop-3444078585", "plugin_lc_probe", "stress_test_bot"):
                self.assertIn(f'ForceEnableMod("{folder}")', settings)
            self.assertTrue((game / "data" / "unsafedata").is_dir())
            self.assertEqual(list((game / "data" / "unsafedata").iterdir()), [])

            command = prepared["command"]
            self.assertEqual(command[0], str(game / "bin64" / "dontstarve_steam_x64.exe"))
            self.assertIn("-persistent_storage_root", command)
            self.assertEqual(command[command.index("-persistent_storage_root") + 1], str(attempt / "persist"))
            self.assertEqual(command[command.index("-conf_dir") + 1], "DoNotStarveTogether")
            self.assertEqual(prepared["cwd"], str(game / "bin64"))
            env = prepared["env_overrides"]
            self.assertEqual(env["DS_LUAJIT_INJECTOR"], str(game / "mods" / "workshop-3444078585" / "Injector.dll"))
            self.assertEqual(env["DS_LUAJIT_PLUGIN_DIR"], str(game / "mods" / "workshop-3444078585" / "plugins"))
            self.assertEqual(env["force_enable_mods"], w.FORCE_MODS)
            self.assertTrue(prepared["logs"]["stdout"].endswith("client_stdout.log"))

    def test_prepare_rerun_is_fresh_and_clears_stale_logs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            game = make_private_game(root)
            work = root / "work"
            first = w.prepare_workspace(work, game, "192.0.2.10", 11000, timeout=1800)
            stale = game / "bin64" / "DontStarveInjector_client.log"
            stale.write_text("stale", encoding="utf-8")
            second = w.prepare_workspace(work, game, "192.0.2.10", 11000, timeout=1800)
            self.assertNotEqual(first["attempt"], second["attempt"])
            self.assertFalse(stale.exists())
            self.assertFalse((second["attempt"] / "logs" / "client_stdout.log").exists())

    def test_prepare_rejects_hardlinked_appid_and_wrong_version(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            game = make_private_game(root)
            outside = root / "outside.txt"
            outside.write_text("322330\n", encoding="ascii")
            appid = game / "bin64" / "steam_appid.txt"
            try:
                os.link(outside, appid)
            except OSError as exc:
                self.skipTest(f"hardlinks unavailable: {exc}")
            with self.assertRaises(w.FixtureError):
                w.prepare_steam_appid(game)
            self.assertEqual(outside.read_text(encoding="ascii"), "322330\n")

            (game / "version.txt").write_text("768998\n", encoding="utf-8")
            with self.assertRaises(w.FixtureError):
                w.validate_private_game(game)

            (game / "version.txt").write_text("768999\n", encoding="utf-8")
            (game / "mods" / "service_probe").mkdir()
            with self.assertRaises(w.FixtureError):
                w.validate_private_game(game)


class ProcessIdentityTest(unittest.TestCase):
    def test_verify_process_record_checks_path_pid_and_args(self) -> None:
        exe = Path("C:/private/game/bin64/dontstarve_steam_x64.exe")
        argv = [str(exe), "-persistent_storage_root", "C:/private/work/persist", "-conf_dir", "DoNotStarveTogether"]
        actual = {"pid": 4242, "image_path": str(exe).replace("/", "\\"), "argv": argv}
        w.verify_process_record(exe, argv, actual, expected_pid=4242)
        for bad in (
            {"pid": 4243, "image_path": actual["image_path"], "argv": argv},
            {"pid": 4242, "image_path": "C:/real/game/bin64/dontstarve_steam_x64.exe", "argv": argv},
            {"pid": 4242, "image_path": actual["image_path"], "argv": argv + ["-extra"]},
        ):
            with self.subTest(bad=bad), self.assertRaises(w.FixtureError):
                w.verify_process_record(exe, argv, bad, expected_pid=4242)

    def test_query_process_reads_real_pid_path_and_command_line(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows only")
        info = w.query_process(os.getpid())
        self.assertEqual(info["pid"], os.getpid())
        self.assertTrue(Path(info["image_path"]).is_file())
        self.assertTrue(info["argv"])
        w.verify_process_record(Path(info["image_path"]), info["argv"], info, expected_pid=os.getpid())

    def test_relaunch_risk_detected_for_foreign_client_process(self) -> None:
        foreign = [{"pid": 777, "name": "dontstarve_steam_x64.exe", "image_path": "C:/private/game/bin64/dontstarve_steam_x64.exe"}]
        with mock.patch.object(w, "processes_named", return_value=foreign):
            with self.assertRaises(w.FixtureError):
                w._assert_no_foreign_client(own_pid=999)
            w._assert_no_foreign_client(own_pid=777)

    def test_launch_preflight_refuses_stale_release_and_missing_steam(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            game = make_private_game(root)
            bundle = w.prepare_workspace(root / "work", game, "192.0.2.10", 11000, timeout=1800)
            release = root / "release.txt"
            release.write_text("ok", encoding="utf-8")
            with mock.patch.object(w.subprocess, "Popen", side_effect=AssertionError("must not launch")):
                with self.assertRaises(w.FixtureError):
                    w.launch_prepared(bundle, release_path=release, timeout=1800)
            release.unlink()
            with mock.patch.object(w, "_steam_processes", return_value=[]), \
                    mock.patch.object(w.subprocess, "Popen", side_effect=AssertionError("must not launch")):
                with self.assertRaises(w.FixtureError):
                    w.launch_prepared(bundle, release_path=release, timeout=1800)

    def test_token_and_release_gate(self) -> None:
        owned = w._OwnedProcess(types.SimpleNamespace(pid=1, returncode=0), Path("x.exe"), ["x.exe"], Path("unused.log"))
        owned._record_line("[lc_probe] TOKEN LG_CLIENT_PLAYER_ACTIVE playeractivated")
        owned._record_line("[lc_probe] TOKEN LC_LOCAL_USERID 123456789")
        owned._record_line("exception_access_violation boom")
        self.assertTrue(owned.has_token("LG_CLIENT_PLAYER_ACTIVE"))
        self.assertEqual(owned.token_bodies("LC_LOCAL_USERID"), ["123456789"])
        self.assertTrue(owned.fatal)

        with tempfile.TemporaryDirectory() as tmp:
            release = Path(tmp) / "release"
            self.assertFalse(w.release_file_ready(release))
            release.write_text("done", encoding="utf-8")
            self.assertTrue(w.release_file_ready(release))

    def test_wait_loop_release_and_timeout(self) -> None:
        class FakeOwned:
            def __init__(self, tokens: set[str], alive: bool = True) -> None:
                self.proc = types.SimpleNamespace(pid=4321, returncode=0, poll=lambda: None)
                self.tokens = tokens
                self.alive_flag = alive
                self.closed = False
                self.fatal = False

            def scan_log_file(self, _path: Path) -> None:
                pass

            def has_token(self, name: str) -> bool:
                return name in self.tokens

            def token_bodies(self, name: str) -> list[str]:
                return ["98765"] if name == "LC_LOCAL_USERID" and name in self.tokens else []

            def verify_identity(self) -> dict:
                return {"pid": 4321}

            def alive(self) -> bool:
                return self.alive_flag

            def close_own(self, timeout_timeout: float, *, deadline: float | None = None) -> tuple[int, bool]:
                self.alive_flag = False
                self.closed = True
                return 0, False

        with tempfile.TemporaryDirectory() as tmp:
            release = Path(tmp) / "release"
            release.write_text("external-ok", encoding="utf-8")
            prepared: dict = {"userid_local_only": None}
            fake = FakeOwned({"LG_CLIENT_PLAYER_ACTIVE", "LC_LOCAL_USERID"})
            with mock.patch.object(w, "_assert_no_foreign_client"):
                result = w._wait_loop(
                    fake, Path(tmp) / "client_log.txt", prepared, mode="release",
                    release=release, deadline=time.monotonic() + 2.0, poll=0.01,
                )
            self.assertTrue(result["release_seen"])
            self.assertTrue(fake.closed)
            self.assertEqual(result["exit_code"], 0)
            self.assertEqual(prepared["userid_local_only"], "98765")

            fake_timeout = FakeOwned(set())
            with mock.patch.object(w, "_assert_no_foreign_client"):
                with self.assertRaises(w.FixtureError):
                    w._wait_loop(
                        fake_timeout, Path(tmp) / "client_log.txt", {}, mode="release",
                        release=release, deadline=time.monotonic() + 0.05, poll=0.01,
                    )


if __name__ == "__main__":
    unittest.main(verbosity=2)
