#!/usr/bin/env python3
"""Offline regression tests for the Windows private DST client fixture.

No game, Steam, WSL or VM is started. Run directly or with unittest:
    python tests/plugin_server/windows_client/test_windows_client_fixture.py
"""

from __future__ import annotations

import io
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
            with self.assertRaises(w.FixtureError):
                w.validate_private_roots(Path("relative-work"), game)
            with self.assertRaises(w.FixtureError):
                w.validate_private_roots(root / "work", Path("relative-game"))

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
                code = w.main([
                    "--work-root", str(root / "work3"), "--game", str(game),
                    "--connect-ip", "192.0.2.10", "--connect-port", "11000",
                    "--mode", "launch", "--release-file", "relative-release",
                ])
                self.assertEqual(code, 2)
                self.assertFalse((root / "work3").exists())

    def test_build_client_env_strips_case_insensitive_conflicts(self) -> None:
        base = {
            "Persistent_Storage_Root": "C:/real",
            "CONF_DIR": "BadConf",
            "Config_Dir": "BadConfig",
            "UGC_DIRECTORY": "C:/real/ugc",
            "FORCE_ENABLE_MODS": "bad_mod",
            "appversiondevpatch": "1",
            "SteamAppId": "480",
            "STEAMGAMEID": "480",
            "SteamClientLaunch": "1",
            "SteamOverlayGameId": "480",
            "steamappuser": "bad",
            "GAME_LUA_MODULE_NAME": "bad.dll",
            "DontStarveInjectorDisable": "1",
            "LOG_LEVEL": "debug",
            "lua_vm_type": "game",
            "DS_LUAJIT_FORCE_DISABLE_VM": "1",
            "STRESS_CHARACTER": "willow",
            "LC_HOST_MODE": "1",
            "KEEP_ME": "ok",
        }
        paths = {"injector": Path("C:/private/Injector.dll"), "plugins": Path("C:/private/plugins")}
        env = w.build_client_env(paths, base)
        for key in (
            "Persistent_Storage_Root", "CONF_DIR", "Config_Dir", "UGC_DIRECTORY",
            "appversiondevpatch", "SteamAppId", "STEAMGAMEID",
            "SteamClientLaunch", "SteamOverlayGameId", "steamappuser",
            "GAME_LUA_MODULE_NAME", "DontStarveInjectorDisable",
            "lua_vm_type", "DS_LUAJIT_FORCE_DISABLE_VM", "STRESS_CHARACTER", "LC_HOST_MODE",
        ):
            self.assertNotIn(key, env)
            self.assertFalse(any(k.casefold() == key.casefold() for k in env), key)
        self.assertEqual(env["KEEP_ME"], "ok")
        self.assertEqual(env["DS_LUAJIT_INJECTOR"], str(paths["injector"]))
        self.assertEqual(env["DS_LUAJIT_PLUGIN_DIR"], str(paths["plugins"]))
        self.assertEqual(env["force_enable_mods"], w.FORCE_MODS)
        self.assertEqual(env["log_level"], "info")
        self.assertNotIn("DS_LUAJIT_LOG_LEVEL", env)


class PrepareTest(unittest.TestCase):
    def test_preflight_rejects_bad_unsafedata_before_any_writes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            game = make_private_game(root)
            unsafe = game / "data" / "unsafedata"
            unsafe.mkdir(parents=True)
            outside = root / "outside.log"
            outside.write_bytes(b"keep")
            try:
                os.link(outside, unsafe / "boot.log")
            except OSError as exc:
                self.skipTest(f"hardlinks unavailable: {exc}")
            work = root / "work"
            with self.assertRaises(w.FixtureError):
                w.prepare_workspace(work, game, "192.0.2.10", 11000, timeout=1800)
            self.assertFalse(work.exists(), "preflight must fail before creating work root")
            self.assertFalse((game / "bin64" / "steam_appid.txt").exists())
            self.assertFalse((game / "mods" / "plugin_lc_probe").exists())
            self.assertEqual(outside.read_bytes(), b"keep")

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
            self.assertIn('rawget(_G, "ThePlayer")', w.USERID_LISTENER)
            self.assertNotIn("AddPlayerPostInit", w.USERID_LISTENER)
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
            self.assertIn("-offline", command)
            self.assertIn("-persistent_storage_root", command)
            self.assertEqual(command[command.index("-persistent_storage_root") + 1], str(attempt / "persist"))
            self.assertEqual(command[command.index("-conf_dir") + 1], "DoNotStarveTogether")
            self.assertIn("-ugc_directory", command)
            self.assertEqual(command[command.index("-ugc_directory") + 1], str(attempt / "ugc"))
            self.assertTrue((attempt / "ugc").is_dir())
            self.assertEqual(prepared["cwd"], str(game / "bin64"))
            env = prepared["env_overrides"]
            self.assertEqual(env["DS_LUAJIT_INJECTOR"], str(game / "mods" / "workshop-3444078585" / "Injector.dll"))
            self.assertEqual(env["DS_LUAJIT_PLUGIN_DIR"], str(game / "mods" / "workshop-3444078585" / "plugins"))
            self.assertEqual(env["force_enable_mods"], w.FORCE_MODS)
            self.assertEqual(env["log_level"], "info")
            self.assertNotIn("DS_LUAJIT_LOG_LEVEL", env)
            self.assertTrue(prepared["logs"]["stdout"].endswith("client_stdout.log"))

    def test_prepare_preserves_unknown_unsafedata_and_rotates_known_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            game = make_private_game(root)
            unsafe = game / "data" / "unsafedata"
            unsafe.mkdir(parents=True)
            (unsafe / "keep.me").write_text("unknown-keep", encoding="utf-8")
            (unsafe / "ds_luajit_boot.log").write_text("old-boot", encoding="utf-8")
            (unsafe / "ds_luajit_injector.path").write_text("old-marker", encoding="utf-8")
            w.prepare_workspace(root / "work", game, "192.0.2.10", 11000, timeout=1800)
            self.assertEqual((unsafe / "keep.me").read_text(encoding="utf-8"), "unknown-keep")
            self.assertFalse((unsafe / "ds_luajit_boot.log").exists())
            self.assertFalse((unsafe / "ds_luajit_injector.path").exists())

    def test_prepare_rejects_plugin_and_deps_links(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outside = root / "outside.dll"
            outside.write_bytes(b"outside")
            game = make_private_game(root)
            deps = game / "mods" / "workshop-3444078585" / "deps"
            deps.mkdir()
            try:
                os.link(outside, deps / "bad.dll")
            except OSError as exc:
                self.skipTest(f"hardlinks unavailable: {exc}")
            with self.assertRaises(w.FixtureError):
                w.prepare_workspace(root / "work", game, "192.0.2.10", 11000, timeout=1800)
            self.assertFalse((root / "work").exists())
            self.assertEqual(outside.read_bytes(), b"outside")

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

    def test_processes_named_filters_before_opening_targets(self) -> None:
        snapshot = [
            {"pid": 10, "name": "python.exe"},
            {"pid": 20, "name": "steam.exe"},
            {"pid": 30, "name": "other.exe"},
            {"pid": 40, "name": "dontstarve_steam.exe"},
        ]
        with mock.patch.object(w, "_snapshot_process_entries", return_value=snapshot), \
                mock.patch.object(w, "_process_image_path", return_value="C:/Steam/steam.exe") as image:
            rows = w.processes_named("steam.exe")
        self.assertEqual(rows, [{"pid": 20, "name": "steam.exe", "image_path": "C:/Steam/steam.exe"}])
        image.assert_called_once_with(20)
        with mock.patch.object(w, "_snapshot_process_entries", return_value=snapshot), \
                mock.patch.object(w, "_process_image_path", return_value="C:/DST/dontstarve_steam.exe") as image:
            both = w.processes_named_any(w.CLIENT_EXE_NAMES)
        self.assertEqual([row["pid"] for row in both], [40])
        image.assert_called_once_with(40)

    def test_scan_log_file_is_incremental(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "client_log.txt"
            log.write_text("Version: 768999\n", encoding="utf-8")
            owned = w._OwnedProcess(
                types.SimpleNamespace(stdout=None), Path("x.exe"), ["x.exe"], Path("unused.log"),
            )
            owned.scan_log_file(log)
            self.assertEqual(owned.observed_snapshot()["versions"], ["768999"])
            first_len = len(owned.lines)
            owned.scan_log_file(log)
            self.assertEqual(len(owned.lines), first_len)
            with log.open("a", encoding="utf-8") as stream:
                stream.write("[StressBot]\tConnecting directly to 192.0.2.10:11000\n")
                stream.write("[Connect] DirectConnect to 192.0.2.10|11000\n")
                stream.write("[StressBot]\tSending spawn request: character=wilson, skin=wilson_none\n")
            owned.scan_log_file(log)
            snapshot = owned.observed_snapshot()
            self.assertEqual(snapshot["bot_direct_connects"], [["192.0.2.10", 11000]])
            self.assertEqual(snapshot["engine_direct_connects"], [["192.0.2.10", 11000]])
            self.assertEqual(snapshot["spawn_requests"], [["wilson", "wilson_none"]])
            self.assertGreater(len(owned.lines), first_len)

    def test_success_gate_requires_all_observed_evidence(self) -> None:
        prepared = {
            "observed": {
                "versions": ["768999"],
                "bot_direct_connects": [["192.0.2.10", 11000]],
                "engine_direct_connects": [["192.0.2.10", 11000]],
                "spawn_requests": [["wilson", "wilson_none"]],
                "userid_values": ["76561198000000000"],
            },
        }
        result = {
            "player_active": True, "world_ready": True, "mod_loaded": True,
            "release_seen": True, "release_before_active": False,
            "release_content": "ok", "exit_code": 0, "forced": False,
        }
        self.assertEqual(w._evaluate_success(prepared, result, "192.0.2.10", 11000), [])
        self.assertTrue(prepared["userid_valid"])
        self.assertTrue(prepared["version_observed"])
        self.assertTrue(prepared["direct_connect_observed"])
        self.assertTrue(prepared["wilson_observed"])

        def failing(mutator) -> list[str]:
            bad = json.loads(json.dumps(prepared))
            bad["observed"].pop("userid_valid", None)
            bad_obs = bad["observed"]
            bad_result = dict(result)
            mutator(bad_obs, bad_result)
            return w._evaluate_success(bad, bad_result, "192.0.2.10", 11000)

        mutations = [
            lambda obs, res: obs.update(versions=["763928"]),
            lambda obs, res: obs.update(bot_direct_connects=[["192.0.2.11", 11000]]),
            lambda obs, res: obs.update(engine_direct_connects=[["192.0.2.10", 11001]]),
            lambda obs, res: obs.update(spawn_requests=[["willow", "willow_none"]]),
            lambda obs, res: obs.update(spawn_requests=[]),
            lambda obs, res: obs.update(userid_values=[]),
            lambda obs, res: obs.update(userid_values=["nil"]),
            lambda obs, res: obs.update(userid_values=["123", "456"]),
            lambda obs, res: res.update(player_active=False),
            lambda obs, res: res.update(release_seen=False),
            lambda obs, res: res.update(release_before_active=True),
            lambda obs, res: res.update(exit_code=1),
        ]
        for mutate in mutations:
            with self.subTest(mutation=mutate):
                self.assertTrue(failing(mutate), "success gate must reject missing/mismatched evidence")

    def test_relaunch_risk_detected_for_foreign_client_process(self) -> None:
        foreign = [{"pid": 777, "name": "dontstarve_steam.exe", "image_path": "C:/DST/dontstarve_steam.exe"}]
        with mock.patch.object(w, "processes_named_any", return_value=foreign):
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
            with mock.patch.object(w.subprocess, "Popen", side_effect=AssertionError("must not launch")):
                with self.assertRaises(w.FixtureError):
                    w.launch_prepared(bundle, release_path=Path("relative-release"), timeout=1800)

    def test_launch_preflight_before_prepare_rejects_host_risks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            game = make_private_game(root)
            sink = mock.Mock()
            cases = [
                (mock.patch.object(w, "_steam_processes", return_value=[]), "missing steam"),
                (mock.patch.object(w, "_steam_processes", return_value=[{"pid": 7, "image_path": "steam.exe"}]), "existing game"),
                (mock.patch.object(w, "_steam_processes", return_value=[{"pid": 7, "image_path": "steam.exe"}]), "existing release"),
            ]
            for index, (patch_ctx, label) in enumerate(cases):
                work = root / f"work{index}"
                release = root / f"release{index}"
                with self.subTest(label=label):
                    with patch_ctx, mock.patch.object(w.subprocess, "Popen", sink):
                        if label == "existing game":
                            with mock.patch.object(w, "processes_named_any", return_value=[
                                {"pid": 888, "name": "dontstarve_steam.exe", "image_path": "C:/DST/dontstarve_steam.exe"},
                            ]):
                                code = w.main([
                                    "--work-root", str(work), "--game", str(game),
                                    "--connect-ip", "192.0.2.10", "--connect-port", "11000",
                                    "--mode", "launch", "--release-file", str(release),
                                ])
                        else:
                            if label == "existing release":
                                release.write_text("stale", encoding="utf-8")
                            with mock.patch.object(w, "processes_named_any", return_value=[]):
                                code = w.main([
                                    "--work-root", str(work), "--game", str(game),
                                    "--connect-ip", "192.0.2.10", "--connect-port", "11000",
                                    "--mode", "launch", "--release-file", str(release),
                                ])
                    self.assertEqual(code, 2)
                    self.assertFalse(work.exists(), "launch preflight must run before prepare writes")
            sink.assert_not_called()

    def test_launch_failure_preserves_state_evidence_and_closes_owned_only(self) -> None:
        class FakeProc:
            def __init__(self) -> None:
                self.pid = 4321
                self.stdout = io.BytesIO(b"")
                self.returncode: int | None = None
                self.terminated = False

            def poll(self) -> int | None:
                return self.returncode

            def wait(self, timeout: float | None = None) -> int:
                self.returncode = 0
                return 0

            def terminate(self) -> None:
                self.terminated = True
                self.returncode = 1

            def kill(self) -> None:
                self.terminated = True
                self.returncode = 1

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            game = make_private_game(root)
            bundle = w.prepare_workspace(root / "work", game, "192.0.2.10", 11000, timeout=60)
            release = root / "release.txt"
            fake = FakeProc()
            real_close = w._OwnedProcess.close_own
            close_calls: list[float | None] = []

            def spy_close(self, timeout_timeout: float, *, deadline: float | None = None):
                close_calls.append(deadline)
                return real_close(self, timeout_timeout, deadline=deadline)

            with mock.patch.object(w, "_steam_processes", return_value=[{"pid": 7, "image_path": "steam.exe"}]), \
                    mock.patch.object(w, "_assert_no_foreign_client"), \
                    mock.patch.object(w, "_post_close_to_pid_windows", return_value=0), \
                    mock.patch.object(w.subprocess, "Popen", return_value=fake), \
                    mock.patch.object(w._OwnedProcess, "close_own", spy_close), \
                    mock.patch.object(w._OwnedProcess, "verify_identity", side_effect=w.FixtureError("identity boom")):
                code = w.launch_prepared(bundle, release_path=release, timeout=2)
            self.assertEqual(code, 1)
            self.assertFalse(fake.terminated)
            self.assertTrue(close_calls)
            self.assertTrue(all(deadline is None for deadline in close_calls))
            prepared = bundle["prepared"]
            self.assertFalse(prepared["passed"])
            self.assertIn("identity boom", " ".join(prepared["errors"]))
            evidence_path = Path(prepared["attempt_root"]) / "evidence.json"
            self.assertTrue(evidence_path.is_file())
            evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
            self.assertIn("world_ready", evidence)
            self.assertFalse(evidence["world_ready"])
            self.assertEqual(evidence["process"]["exit_code"], 0)
            self.assertFalse(evidence["passed"])
            self.assertTrue(evidence.get("raw_logs"))
            self.assertTrue(evidence["errors"])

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

    def test_write_fresh_file_handles_partial_os_write(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "partial.bin"
            real_write = os.write

            def partial(fd: int, data: bytes) -> int:
                chunk = bytes(data[:3])
                return real_write(fd, chunk)

            with mock.patch.object(w.os, "write", side_effect=partial):
                w._write_fresh_file(target, b"abcdefghij", label="partial")
            self.assertEqual(target.read_bytes(), b"abcdefghij")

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

            def observed_snapshot(self) -> dict:
                return {
                    "versions": [], "bot_direct_connects": [], "engine_direct_connects": [],
                    "spawn_requests": [],
                    "userid_values": ["98765"] if "LC_LOCAL_USERID" in self.tokens else [],
                    "tokens": sorted(self.tokens),
                }

            def close_own(self, timeout_timeout: float, *, deadline: float | None = None) -> tuple[int, bool]:
                self.alive_flag = False
                self.closed = True
                return 0, False

        with tempfile.TemporaryDirectory() as tmp:
            release = Path(tmp) / "release"
            release.write_text("external-ok", encoding="utf-8")
            prepared: dict = {
                "userid_local_only": None, "observed": {},
                "player_active": False, "world_ready": False, "release_seen": False,
            }
            fake = FakeOwned({"LG_CLIENT_PLAYER_ACTIVE", "LC_LOCAL_USERID"})
            result = {
                "player_active": False, "world_ready": False, "release_seen": False,
                "release_before_active": False, "exit_code": None, "forced": False,
            }
            with mock.patch.object(w, "_assert_no_foreign_client"), \
                    mock.patch("builtins.print") as printed:
                result = w._wait_loop(
                    fake, Path(tmp) / "client_log.txt", prepared, mode="release",
                    release=release, deadline=time.monotonic() + 2.0, poll=0.01,
                    result=result,
                )
            self.assertTrue(any("userid_local=98765" in str(call.args[0]) for call in printed.call_args_list))
            self.assertTrue(result["release_seen"])
            self.assertTrue(fake.closed)
            self.assertEqual(result["exit_code"], 0)
            self.assertEqual(prepared["userid_local_only"], "98765")

            fake_timeout = FakeOwned(set())
            missing_release = Path(tmp) / "missing-release"
            timeout_result = {
                "player_active": False, "world_ready": False, "release_seen": False,
                "release_before_active": False, "exit_code": None, "forced": False,
            }
            with mock.patch.object(w, "_assert_no_foreign_client"):
                with self.assertRaises(w.FixtureError):
                    w._wait_loop(
                        fake_timeout, Path(tmp) / "client_log.txt", {}, mode="release",
                        release=missing_release, deadline=time.monotonic() + 0.05, poll=0.01,
                        result=timeout_result,
                    )

            fake_early = FakeOwned(set())
            early_result = {
                "player_active": False, "world_ready": False, "release_seen": False,
                "release_before_active": False, "exit_code": None, "forced": False,
            }
            with mock.patch.object(w, "_assert_no_foreign_client"):
                with self.assertRaises(w.FixtureError):
                    w._wait_loop(
                        fake_early, Path(tmp) / "client_log.txt", {}, mode="release",
                        release=release, deadline=time.monotonic() + 2.0, poll=0.01,
                        result=early_result,
                    )
            self.assertTrue(early_result["release_before_active"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
