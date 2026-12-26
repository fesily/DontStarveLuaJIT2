#!/usr/bin/env python3
"""Offline negative/positive safety guards for plugin_server private sandboxes.

No game, injector, hook, host Steam or CTest process is launched by this file.
It exercises path/marker/walk/inode/UGC/argv/env refusal cases against temp
directories only.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import socket
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

TESTS_DIR = Path(__file__).resolve().parents[1]
PLUGIN_SERVER = Path(__file__).resolve().parent
for _path in (TESTS_DIR, PLUGIN_SERVER):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import isolation  # noqa: E402
import preflight_isolation_check as gate  # noqa: E402
import run_live_acceptance  # noqa: E402
import run_plugin_services_live as services  # noqa: E402

BUILD_CLIENT_EXE = "bin64/dontstarve_steam_x64"
BUILD_SERVER_EXE = "bin64/dontstarve_dedicated_server_nullrenderer_x64"


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def make_dist(root: Path) -> Path:
    (root / "plugins" / "plugin_physics_jolt").mkdir(parents=True)
    (root / "plugins" / "plugin_network_stats").mkdir(parents=True)
    (root / "plugins" / "plugin_dummy").mkdir(parents=True)
    (root / "deps").mkdir(parents=True)
    (root / "bin64" / "linux" / "lib64").mkdir(parents=True)
    (root / "libInjector.so").write_bytes(b"libInjector-test")
    (root / "bin64" / "linux" / "lib64" / "libInjector.so").write_bytes(b"stub-test")
    (root / "deps" / "liblua51DS.so").write_bytes(b"vm-test")
    for name, data in (
        ("plugins/plugin_physics_jolt/libdj_backend.so", b"backend"),
        ("plugins/plugin_physics_jolt/libJolt.so", b"jolt"),
        ("plugins/plugin_physics_jolt/sdk_physics_jolt.so", b"jolt-sdk"),
        ("plugins/plugin_network_stats/sdk_network_stats.so", b"net-sdk"),
        ("plugins/plugin_dummy/.keep", b"dummy"),
    ):
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_bytes(data)
    return root


def make_sandbox(tmp: Path) -> dict:
    tmp = tmp.resolve()
    real_source = tmp / "real_game_source"
    real_source.mkdir()
    sandbox = tmp / "sandbox"
    game = sandbox / "game"
    state = sandbox / "state"
    evidence = sandbox / "evidence"
    for path in (game / "bin64", game / "data" / "unsafedata", game / "mods",
                 state, evidence):
        path.mkdir(parents=True)
    (game / "bin64" / "dontstarve_dedicated_server_nullrenderer_x64").write_bytes(b"server")
    (game / "bin64" / "dontstarve_steam_x64").write_bytes(b"client")
    (game / "version.txt").write_text("768999\n", encoding="utf-8")
    dist = make_dist(evidence / "dist-unpacked")
    count, manifest = isolation.manifest_sha256(dist)
    isolation.init_private_state_marker(state)
    isolation.init_private_evidence_marker(
        evidence, dist_root=dist,
        dist_libinjector_sha256=sha(dist / "libInjector.so"),
        dist_preload_sha256=sha(dist / "bin64" / "linux" / "lib64" / "libInjector.so"),
        dist_manifest_sha256=manifest,
    )
    isolation.init_private_game_marker(
        game, source_real_game=real_source,
        server_exe_sha256=sha(game / BUILD_SERVER_EXE),
        client_exe_sha256=sha(game / BUILD_CLIENT_EXE),
    )
    return {"tmp": tmp, "sandbox": sandbox, "game": game, "state": state,
            "evidence": evidence, "dist": dist, "real_source": real_source}


def make_protected_snapshot(tmp: Path, protected_dir: Path) -> Path:
    protected_dir.mkdir(parents=True, exist_ok=True)
    canary = protected_dir / "canary.bin"
    canary.write_bytes(b"protected")
    st = canary.lstat()
    root_st = protected_dir.lstat()
    data = {
        "schema": 2,
        "completed": True,
        "errors": [],
        "paths": {
            "protected_test": {
                "path": str(protected_dir),
                "realpath": str(protected_dir),
                "meta": {"dev": root_st.st_dev, "ino": root_st.st_ino},
            }
        },
        "sections": {
            "protected_full": {
                "completed": True,
                "truncated": False,
                "root": {"dev": root_st.st_dev, "ino": root_st.st_ino},
                "entries": [{
                    "path": "canary.bin", "kind": "file",
                    "dev": st.st_dev, "ino": st.st_ino, "nlink": st.st_nlink,
                }],
            }
        },
    }
    path = tmp / "protected_snapshot.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def make_plan(sandbox: dict, *, root: Path | None = None) -> dict:
    game = sandbox["game"]
    state = sandbox["state"]
    evidence = sandbox["evidence"]
    dist = sandbox["dist"]
    home = state / "home"
    for path in (home / ".config", home / ".local" / "share", home / ".cache",
                 state / "tmp", state / "klei"):
        path.mkdir(parents=True, exist_ok=True)
    persist = state / "klei" / "persist"
    (persist / "DoNotStarveTogether" / "Test1" / "Master").mkdir(parents=True, exist_ok=True)
    ugc = state / "ugc"
    (ugc / "content" / "322330").mkdir(parents=True, exist_ok=True)
    staged = evidence / "work" / "dists" / "test"
    if not staged.exists():
        import shutil
        shutil.copytree(dist, staged)
    exe = game / BUILD_SERVER_EXE
    env = {
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_DATA_HOME": str(home / ".local" / "share"),
        "XDG_CACHE_HOME": str(home / ".cache"),
        "TMPDIR": str(state / "tmp"),
        "GAME_DIR": str(game),
        "DST_GAME_DIR": str(game),
        "KLEI_ROOT": str(state / "klei"),
        "DS_LUAJIT_INJECTOR": str(staged / "libInjector.so"),
        "DS_LUAJIT_INJECTOR_DIR": str(staged),
        "DS_LUAJIT_PLUGIN_DIR": str(staged / "plugins"),
        "LD_PRELOAD": str(staged / "bin64" / "linux" / "lib64" / "libInjector.so"),
        "LD_LIBRARY_PATH": f"{staged / 'deps'}:{staged}",
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TERM": "dumb",
        "log_level": "info",
    }
    argv = [
        str(exe), "-offline",
        "-persistent_storage_root", str(persist),
        "-conf_dir", "DoNotStarveTogether",
        "-cluster", "Test1",
        "-shard", "Master",
        "-ugc_directory", str(ugc),
    ]
    return {
        "scenario": "unit_gate",
        "role": "server",
        "private_roots": {
            "game": str(game),
            "state": str(state),
            "evidence": str(evidence),
        },
        "exe": str(exe),
        "cwd": str(game / "bin64"),
        "staged_dist": str(staged),
        "argv": argv,
        "env": env,
    }


def write_plan(path: Path, plan: dict) -> Path:
    path.write_text(json.dumps(plan, indent=2), encoding="utf-8")
    return path


class IsolationGuardBase(unittest.TestCase):
    def setUp(self) -> None:
        tmp_obj = tempfile.TemporaryDirectory()
        self.addCleanup(tmp_obj.cleanup)
        self.tmp = Path(tmp_obj.name).resolve()
        self.sb = make_sandbox(self.tmp)
        self.protected = self.tmp / "protected_host"
        self.snapshot = make_protected_snapshot(self.tmp, self.protected)

    def verify(self, plan: dict) -> list[str]:
        plan_path = write_plan(self.tmp / "plan.json", plan)
        errors, _ = gate.verify_plan(plan_path, self.snapshot)
        return errors


class GatePositiveAndBypassTest(IsolationGuardBase):
    def test_positive_plan_passes(self) -> None:
        errors = self.verify(make_plan(self.sb))
        self.assertEqual(errors, [])

    def test_cluster_dot_and_dotdot_rejected(self) -> None:
        for cluster in (".", "..", "../x"):
            with self.subTest(cluster=cluster):
                plan = make_plan(self.sb)
                idx = plan["argv"].index("-cluster") + 1
                plan["argv"][idx] = cluster
                errors = self.verify(plan)
                self.assertTrue(errors)
                self.assertTrue(any("cluster" in error for error in errors), errors)

    def test_persist_and_ugc_inside_game_rejected(self) -> None:
        for flag, value in (
            ("-persistent_storage_root", self.sb["game"] / "data"),
            ("-ugc_directory", self.sb["game"] / "mods"),
        ):
            with self.subTest(flag=flag):
                plan = make_plan(self.sb)
                idx = plan["argv"].index(flag) + 1
                plan["argv"][idx] = str(value)
                errors = self.verify(plan)
                self.assertTrue(any("must not be inside private game" in e for e in errors), errors)

    def test_missing_ugc_rejected(self) -> None:
        plan = make_plan(self.sb)
        idx = plan["argv"].index("-ugc_directory")
        del plan["argv"][idx:idx + 2]
        errors = self.verify(plan)
        self.assertTrue(any("-ugc_directory" in error for error in errors), errors)

    def test_duplicate_bare_flag_rejected(self) -> None:
        plan = make_plan(self.sb)
        plan["argv"].append("-offline")
        errors = self.verify(plan)
        self.assertTrue(any("exactly one -offline" in error for error in errors), errors)

    def test_duplicate_ld_library_path_rejected(self) -> None:
        plan = make_plan(self.sb)
        plan["env"]["LD_LIBRARY_PATH"] += ":" + plan["env"]["LD_LIBRARY_PATH"].split(":")[0]
        errors = self.verify(plan)
        self.assertTrue(any("duplicate" in error for error in errors), errors)

    def test_env_inside_game_and_client_keys_rejected(self) -> None:
        plan = make_plan(self.sb)
        plan["env"]["HOME"] = str(self.sb["game"] / "data")
        plan["env"]["XDG_RUNTIME_DIR"] = "/run/user/1000"
        errors = self.verify(plan)
        self.assertTrue(any("env HOME" in error for error in errors), errors)
        self.assertTrue(any("not allowlisted" in error for error in errors), errors)

    def test_client_role_rejected(self) -> None:
        plan = make_plan(self.sb)
        plan["role"] = "client"
        errors = self.verify(plan)
        self.assertTrue(any("role must be server" in error for error in errors), errors)

    def test_non_empty_unsafedata_rejected(self) -> None:
        (self.sb["game"] / "data" / "unsafedata" / "stale.log").write_text("stale")
        errors = self.verify(make_plan(self.sb))
        self.assertTrue(any("must be empty before launch" in error for error in errors), errors)

    def test_symlink_in_game_and_staged_dist_rejected(self) -> None:
        outside = self.tmp / "outside.txt"
        outside.write_text("outside")
        link = self.sb["game"] / "bin64" / "evil-link"
        os.symlink(outside, link)
        errors = self.verify(make_plan(self.sb))
        self.assertTrue(any("symlink forbidden" in error for error in errors), errors)
        link.unlink()
        plan = make_plan(self.sb)
        staged = Path(plan["staged_dist"])
        os.symlink(outside, staged / "evil-link")
        errors = self.verify(plan)
        self.assertTrue(any("symlink forbidden" in error for error in errors), errors)

    def test_protected_inode_collision_and_hardlink_rejected(self) -> None:
        canary = self.protected / "canary.bin"
        os.link(canary, self.sb["game"] / "bin64" / "hardlink-canary")
        errors = self.verify(make_plan(self.sb))
        self.assertTrue(any("hardlink forbidden" in e or "shares inode" in e for e in errors), errors)

    def test_schema2_snapshot_required(self) -> None:
        data = json.loads(self.snapshot.read_text())
        data["schema"] = 1
        self.snapshot.write_text(json.dumps(data))
        errors = self.verify(make_plan(self.sb))
        self.assertTrue(any("schema 2" in error for error in errors), errors)
        data["schema"] = 2
        data["completed"] = False
        self.snapshot.write_text(json.dumps(data))
        errors = self.verify(make_plan(self.sb))
        self.assertTrue(any("incomplete" in error for error in errors), errors)


class RunnerSafetyRefusalTest(IsolationGuardBase):
    def test_prepare_dist_returns_path(self) -> None:
        work_root = self.sb["evidence"] / "work2"
        isolation.safe_mkdir(work_root, self.sb["evidence"], "evidence", "work2")
        cases = [
            "live_01_cold_start_all_enabled",
            "live_03_jolt_plugin_absent",
            "live_04_missing_provider_jolt",
            "live_05_missing_provider_network_stats",
            "live_06_missing_backend_no_deps_fallback",
            "live_07_missing_libjolt_no_deps_fallback",
            "live_08_legacy_sdk_and_undeclared_ignored",
            "live_09_repo_run_physics_jolt.enabled",
            "live_09_repo_run_physics_jolt.disabled",
            "live_09_repo_run_physics_jolt.plugin_absent",
            "live_09_repo_run_physics_jolt.missing_backend",
            "live_09_repo_run_physics_jolt.missing_libjolt",
            "live_09_repo_run_physics_jolt.missing_provider",
        ]
        for scenario in cases:
            with self.subTest(scenario=scenario):
                dist = run_live_acceptance.prepare_dist(
                    scenario, self.sb["dist"], work_root, self.sb["evidence"])
                self.assertIsInstance(dist, Path)
                self.assertEqual(dist, work_root / "dists" / scenario)
                self.assertTrue((dist / "libInjector.so").is_file())
                isolation.scan_tree_no_links(dist, f"prepared test dist {scenario}")

    def test_runner_resolves_symlink_and_unmarked_game_before_mutation(self) -> None:
        canary_dir = self.tmp / "real_like" / "data" / "unsafedata"
        canary_dir.mkdir(parents=True)
        canary = canary_dir / "canary.txt"
        canary.write_text("keep")
        args = SimpleNamespace(
            game_dir=self.sb["game"],
            dist_unpacked=self.sb["dist"],
            evidence_root=self.sb["evidence"],
            protected_snapshot=self.snapshot,
        )
        # Symlinked game root is rejected before any clear/delete.
        link = self.tmp / "game-link"
        os.symlink(self.sb["game"], link)
        bad_link = copy.copy(args)
        bad_link.game_dir = link
        with self.assertRaises(SystemExit):
            run_live_acceptance.resolve_cli_paths(bad_link)
        self.assertTrue(canary.is_file())
        # Unmarked real-like game path is rejected before any clear/delete.
        bad_unmarked = copy.copy(args)
        bad_unmarked.game_dir = canary_dir.parent.parent
        with self.assertRaises(SystemExit):
            run_live_acceptance.resolve_cli_paths(bad_unmarked)
        self.assertEqual(canary.read_text(), "keep")
        # services entry has the same refusal and needs state root.
        svc_args = SimpleNamespace(
            game_dir=canary_dir.parent.parent,
            dist_unpacked=self.sb["dist"],
            evidence_root=self.sb["evidence"],
            state_root=self.sb["state"],
            protected_snapshot=self.snapshot,
        )
        with self.assertRaises(SystemExit):
            services.resolve_args(svc_args)
        self.assertEqual(canary.read_text(), "keep")

    def test_clear_unsafedata_refuses_symlink_without_deleting_target(self) -> None:
        outside = self.tmp / "outside_canary"
        outside.mkdir()
        canary = outside / "keep.txt"
        canary.write_text("keep")
        unsafed = self.sb["game"] / "data" / "unsafedata"
        unsafed.rmdir()
        os.symlink(outside, unsafed)
        with self.assertRaises(isolation.IsolationError):
            isolation.safe_clear_unsafedata(self.sb["game"])
        self.assertEqual(canary.read_text(), "keep")

    def test_safe_reset_dir_refuses_outside_root_and_symlinks(self) -> None:
        canary_dir = self.tmp / "canary_dir"
        canary_dir.mkdir()
        canary = canary_dir / "keep.txt"
        canary.write_text("keep")
        with self.assertRaises(isolation.IsolationError):
            isolation.safe_reset_dir(canary_dir, self.sb["state"], "state", "outside")
        self.assertEqual(canary.read_text(), "keep")
        with self.assertRaises(isolation.IsolationError):
            isolation.safe_reset_dir(self.sb["state"], self.sb["state"], "state", "root")
        target = self.sb["state"] / "tree"
        target.mkdir()
        os.symlink(canary_dir, target / "link")
        with self.assertRaises(isolation.IsolationError):
            isolation.safe_reset_dir(target, self.sb["state"], "state", "symlink tree")
        self.assertEqual(canary.read_text(), "keep")
        self.assertTrue((target / "link").is_symlink())

    def test_overlapping_roots_and_marker_tamper_rejected(self) -> None:
        nested_state = self.sb["game"] / "state-inside-game"
        nested_state.mkdir()
        isolation.init_private_state_marker(nested_state)
        with self.assertRaises(isolation.IsolationError):
            isolation.require_sandbox_roots(
                self.sb["game"], self.sb["evidence"], nested_state)
        # Copied marker into another directory fails root mismatch.
        other_game = self.tmp / "other_game"
        (other_game / "bin64").mkdir(parents=True)
        (other_game / "data" / "unsafedata").mkdir(parents=True)
        (other_game / "mods").mkdir()
        (other_game / "bin64" / "dontstarve_dedicated_server_nullrenderer_x64").write_bytes(b"server")
        (other_game / "bin64" / "dontstarve_steam_x64").write_bytes(b"client")
        marker = self.sb["game"] / isolation.GAME_MARKER
        (other_game / isolation.GAME_MARKER).write_text(
            marker.read_text(encoding="utf-8"), encoding="utf-8")
        with self.assertRaises(isolation.IsolationError):
            isolation.require_private_game(other_game)
        # Tampered executable hash fails closed.
        exe = self.sb["game"] / BUILD_SERVER_EXE
        exe.write_bytes(exe.read_bytes() + b"x")
        with self.assertRaises(isolation.IsolationError):
            isolation.require_private_game(self.sb["game"])

    def test_stage_private_mod_refuses_stale_and_cleans(self) -> None:
        import shutil

        dest = self.sb["game"] / "mods" / "stale_mod"
        dest.mkdir()
        (dest / "keep").write_text("keep")
        with self.assertRaises(isolation.IsolationError):
            with isolation.stage_private_mod(
                    self.sb["game"], run_live_acceptance.PROBE_SERVICE, "stale_mod"):
                pass
        self.assertTrue((dest / "keep").is_file())
        shutil.rmtree(dest)
        with isolation.stage_private_mod(
                self.sb["game"], run_live_acceptance.PROBE_SERVICE, "service_probe") as staged:
            self.assertTrue((staged / "plugin.json").is_file())
            isolation.scan_tree_no_links(staged, "staged fixture")
        self.assertFalse((self.sb["game"] / "mods" / "service_probe").exists())

    def test_fixed_port_conflict_fails(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("0.0.0.0", 0))
            port = sock.getsockname()[1]
            with self.assertRaises(isolation.IsolationError):
                services.require_fixed_udp_port(port)

    def test_prepare_private_sandbox_minimal_fake_game(self) -> None:
        import prepare_private_sandbox as prep
        fake_real = self.tmp / "fake_real_game"
        (fake_real / "bin64" / "lib64").mkdir(parents=True)
        (fake_real / "data" / "unsafedata").mkdir(parents=True)
        (fake_real / "data" / "asset.bin").write_text("asset")
        (fake_real / "data" / "unsafedata" / "stale").write_text("stale")
        (fake_real / "bin64" / "dontstarve_dedicated_server_nullrenderer_x64").write_bytes(b"s")
        (fake_real / "bin64" / "dontstarve_steam_x64").write_bytes(b"c")
        (fake_real / "bin64" / "steam_appid.txt").write_text("322330")
        (fake_real / "bin64" / "lib64" / "libsteam_api.so").write_bytes(b"steamapi")
        (fake_real / "version.txt").write_text("768999\n")
        new_sb = self.tmp / "prepared_sb"
        result = prep.prepare(fake_real, self.sb["dist"], new_sb)
        self.assertEqual(result["game_dir"], str(new_sb / "game"))
        self.assertFalse((new_sb / "steam-lib").exists())
        self.assertFalse((new_sb / "game" / "bin64" / "steam.pid").exists())
        self.assertEqual(list((new_sb / "game" / "data" / "unsafedata").iterdir()), [])
        isolation.require_private_game(new_sb / "game")
        isolation.require_private_state(new_sb / "state")
        isolation.require_private_evidence(new_sb / "evidence")


if __name__ == "__main__":
    unittest.main()
