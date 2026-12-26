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
import re
import socket
import stat
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

TESTS_DIR = Path(__file__).resolve().parents[1]
PLUGIN_SERVER = Path(__file__).resolve().parent
for _path in (TESTS_DIR, PLUGIN_SERVER):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import isolation  # noqa: E402
import preflight_isolation_check as gate  # noqa: E402
import protected_snapshot as snapshot_tool  # noqa: E402
import run_live_acceptance  # noqa: E402
import run_dedicated_sim_pause as pause  # noqa: E402
import run_physics_jolt as jolt_helper  # noqa: E402
import run_plugin_services_live as services  # noqa: E402
import sim_pause_checks  # noqa: E402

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


def make_driftable_snapshot(
    tmp: Path,
    protected_dir: Path,
    *,
    entry_devino: tuple[int, int],
    entry_path: str = "config/localconfig.vdf",
    section: str = "steam_install_userdata_full",
    missing_scope: bool = False,
    static_devino: tuple[int, int] | None = None,
    omit_entry_path: bool = False,
) -> Path:
    protected_dir.mkdir(parents=True, exist_ok=True)
    current_path = protected_dir / entry_path
    current_path.parent.mkdir(parents=True, exist_ok=True)
    current_path.write_text("replacement\n", encoding="utf-8")
    root_st = protected_dir.lstat()
    entry = {
        "kind": "file",
        "dev": entry_devino[0],
        "ino": entry_devino[1],
        "nlink": 1,
    }
    if not omit_entry_path:
        entry["path"] = entry_path
        entry["realpath"] = str(current_path)
    sections = {
        section: {
            "completed": True,
            "truncated": False,
            "root": {
                "dev": root_st.st_dev,
                "ino": root_st.st_ino,
                "kind": "dir",
                "realpath": str(protected_dir),
            },
            "entries": [entry],
        }
    }
    if static_devino is not None:
        sections["protected_full"] = {
            "completed": True,
            "truncated": False,
            "entries": [{
                "path": "canary.bin", "kind": "file",
                "dev": static_devino[0], "ino": static_devino[1], "nlink": 1,
            }],
        }
    paths = {
        "protected_test": {
            "path": str(protected_dir),
            "realpath": str(protected_dir),
        }
    }
    if missing_scope:
        paths["missing_scope"] = {
            "path": str(protected_dir / "missing-root"),
            "realpath": str(protected_dir / "missing-root"),
        }
    data = {
        "schema": 2,
        "completed": True,
        "errors": [],
        "paths": paths,
        "sections": sections,
    }
    path = tmp / "driftable_snapshot.json"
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
        "LD_LIBRARY_PATH": os.pathsep.join(map(str, (staged / "deps", staged))),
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
    def fixture_link(self, target: Path, link: Path) -> None:
        try:
            link.symlink_to(target, target_is_directory=target.is_dir())
        except OSError as exc:
            if getattr(exc, "winerror", None) == 1314:
                self.skipTest("Windows symlink privilege unavailable")
            raise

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
    def verify_snapshot(self, plan: dict, snapshot: Path) -> tuple[list[str], dict]:
        plan_path = write_plan(self.tmp / "plan.json", plan)
        return gate.verify_plan(plan_path, snapshot)

    def test_positive_plan_passes(self) -> None:
        errors = self.verify(make_plan(self.sb))
        self.assertEqual(errors, [])

    def test_stale_driftable_steam_inode_reuse_allowed_with_diagnostic(self) -> None:
        plan = make_plan(self.sb)
        private_dir = self.sb["state"] / "klei" / "reused-session"
        private_dir.mkdir(parents=True)
        st = private_dir.lstat()
        protected_dir = self.tmp / "steam_protected"
        snapshot = make_driftable_snapshot(
            self.tmp, protected_dir, entry_devino=(st.st_dev, st.st_ino))
        # Deliberately snapshot kind=file while the private inode is a dir:
        # reuse must be proven by path/rescan evidence, never by node type.
        errors, info = self.verify_snapshot(plan, snapshot)
        self.assertEqual(errors, [])
        diagnostics = info["inode_collision_diagnostics"]
        self.assertEqual(len(diagnostics), 1)
        diag = diagnostics[0]
        self.assertEqual(diag["decision"], "allowed_stale_steam_inode_reuse")
        self.assertEqual(diag["reason"],
                         "driftable Steam original paths replaced and current protected "
                         "scope does not reference inode")
        self.assertEqual(diag["matched_nodes"][0]["section"], "steam_install_userdata_full")
        self.assertTrue(diag["original_path_checks"][0]["replaced"])
        self.assertFalse(diag["protected_scope_scan"]["inode_referenced"])

    def test_static_protected_node_collision_still_rejected(self) -> None:
        plan = make_plan(self.sb)
        private_file = self.sb["state"] / "klei" / "static-private.bin"
        private_file.write_bytes(b"private")
        st = private_file.lstat()
        protected_dir = self.tmp / "steam_protected_static"
        snapshot = make_driftable_snapshot(
            self.tmp, protected_dir, entry_devino=(st.st_dev, st.st_ino),
            static_devino=(st.st_dev, st.st_ino))
        errors, info = self.verify_snapshot(plan, snapshot)
        self.assertTrue(any("static protected host node" in e for e in errors), errors)
        diag = info["inode_collision_diagnostics"][0]
        self.assertEqual(diag["decision"], "rejected")
        self.assertEqual(diag["reason"], "static_protected_node_conflict")

    def test_steam_static_manifest_collision_rejected(self) -> None:
        plan = make_plan(self.sb)
        private_file = self.sb["state"] / "klei" / "manifest-private.bin"
        private_file.write_bytes(b"private")
        st = private_file.lstat()
        protected_dir = self.tmp / "steam_protected_manifest"
        snapshot = make_driftable_snapshot(
            self.tmp, protected_dir, entry_devino=(st.st_dev, st.st_ino),
            section="steam_appmanifest_322330")
        errors, info = self.verify_snapshot(plan, snapshot)
        self.assertTrue(any("static protected host node" in e for e in errors), errors)
        self.assertEqual(
            info["inode_collision_diagnostics"][0]["reason"],
            "static_protected_node_conflict")

    def test_stale_inode_still_referenced_in_protected_scope_rejected(self) -> None:
        plan = make_plan(self.sb)
        private_dir = self.sb["state"] / "klei" / "still-referenced"
        private_dir.mkdir(parents=True)
        st = private_dir.lstat()
        protected_dir = self.tmp / "steam_protected_referenced"
        snapshot = make_driftable_snapshot(
            self.tmp, protected_dir, entry_devino=(st.st_dev, st.st_ino))
        self.fixture_link(private_dir, protected_dir / "alias-to-private")
        errors, info = self.verify_snapshot(plan, snapshot)
        self.assertTrue(any("still referenced by current protected scope" in e
                            for e in errors), errors)
        diag = info["inode_collision_diagnostics"][0]
        self.assertEqual(diag["reason"], "inode_still_referenced")
        self.assertTrue(diag["protected_scope_scan"]["inode_referenced"])

    def test_stale_scan_failure_and_missing_evidence_rejected(self) -> None:
        plan = make_plan(self.sb)
        private_dir = self.sb["state"] / "klei" / "scan-fail"
        private_dir.mkdir(parents=True)
        st = private_dir.lstat()
        protected_dir = self.tmp / "steam_protected_missing"
        snapshot = make_driftable_snapshot(
            self.tmp, protected_dir, entry_devino=(st.st_dev, st.st_ino),
            missing_scope=True)
        errors, info = self.verify_snapshot(plan, snapshot)
        self.assertTrue(any("protected scope rescan failed" in e for e in errors), errors)
        self.assertEqual(
            info["inode_collision_diagnostics"][0]["reason"],
            "protected_scope_scan_failed")
        protected_dir2 = self.tmp / "steam_protected_no_path"
        snapshot2 = make_driftable_snapshot(
            self.tmp, protected_dir2, entry_devino=(st.st_dev, st.st_ino),
            omit_entry_path=True)
        errors2, info2 = self.verify_snapshot(plan, snapshot2)
        self.assertTrue(any("insufficient evidence" in e for e in errors2), errors2)
        self.assertEqual(
            info2["inode_collision_diagnostics"][0]["reason"],
            "original_path_not_replaced")

    def test_original_path_same_inode_and_real_hardlink_rejected(self) -> None:
        plan = make_plan(self.sb)
        private_file = self.sb["state"] / "klei" / "original-same.bin"
        private_file.write_bytes(b"private")
        st = private_file.lstat()
        result = gate._check_original_path_replaced(
            {"path": str(private_file)}, (st.st_dev, st.st_ino))
        self.assertFalse(result["replaced"])
        canary = self.protected / "canary.bin"
        os.link(canary, self.sb["game"] / "bin64" / "hardlink-canary")
        errors = self.verify(plan)
        self.assertTrue(any("hardlink forbidden" in e or "shares inode" in e
                            for e in errors), errors)

    def test_log_level_optional_and_allowlisted(self) -> None:
        plan = make_plan(self.sb)
        del plan["env"]["log_level"]
        self.assertEqual(self.verify(plan), [])
        plan = make_plan(self.sb)
        plan["env"]["log_level"] = "debug"
        self.assertEqual(self.verify(plan), [])
        plan = make_plan(self.sb)
        plan["env"]["log_level"] = "unset"
        errors = self.verify(plan)
        self.assertTrue(any("log_level not allowlisted" in error for error in errors), errors)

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
        paths = plan["env"]["LD_LIBRARY_PATH"]
        plan["env"]["LD_LIBRARY_PATH"] = paths + os.pathsep + paths.split(os.pathsep)[0]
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
        self.fixture_link(outside, link)
        errors = self.verify(make_plan(self.sb))
        self.assertTrue(any("symlink forbidden" in error for error in errors), errors)
        link.unlink()
        plan = make_plan(self.sb)
        staged = Path(plan["staged_dist"])
        self.fixture_link(outside, staged / "evil-link")
        errors = self.verify(plan)
        self.assertTrue(any("symlink forbidden" in error for error in errors), errors)

    # The stale-inode/hardlink policy tests live in GatePositiveAndBypassTest.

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
        self.fixture_link(self.sb["game"], link)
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
        self.fixture_link(outside, unsafed)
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
        self.fixture_link(canary_dir, target / "link")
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
            # Outside the offline LAN range is rejected explicitly.
            with self.assertRaises(isolation.IsolationError):
                services.require_fixed_udp_port(11998)
            if not 10998 <= port <= 11018:
                for candidate in range(10998, 11019):
                    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    try:
                        probe.bind(("0.0.0.0", candidate))
                    except OSError:
                        probe.close()
                        continue
                    with self.assertRaises(isolation.IsolationError):
                        services.require_fixed_udp_port(candidate)
                    probe.close()
                    break

    def test_pause_requires_complete_mod_and_stages_one_root(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            game = Path(temp)
            (game / "mods").mkdir()
            source = game / "package"
            (source / "plugins").mkdir(parents=True)
            injector = source / "Injector.dll"
            injector.touch()
            stub = source / "bin64/linux/lib64/libInjector.so"
            stub.parent.mkdir(parents=True)
            stub.touch()
            dest = game / "mods" / pause.TOOLCHAIN
            dest.mkdir()
            original = dest / "original.txt"
            original.write_text("keep")
            with patch.object(pause, "_real_injector", return_value=injector), ExitStack() as cleanup:
                with self.assertRaises(FileNotFoundError):
                    pause.stage_toolchain(game, cleanup)
                for name in ("modinfo.lua", "modmain.lua", "modworldgenmain.lua"):
                    (source / name).touch()
                env = pause.stage_toolchain(game, cleanup)
                self.assertEqual(env["DS_LUAJIT_INJECTOR_DIR"], str(dest))
                self.assertEqual(env["DS_LUAJIT_INJECTOR"], str(dest / injector.name))
                self.assertEqual(env["DS_LUAJIT_PLUGIN_DIR"], str(dest / "plugins"))
                self.assertFalse(injector.samefile(dest / injector.name))
                self.assertFalse(original.exists())
            self.assertEqual(original.read_text(), "keep")
            self.assertFalse((dest / injector.name).exists())
            self.assertTrue(injector.exists())

    def test_userid_hash_and_lan_port(self) -> None:
        import hashlib
        self.assertEqual(
            services.userid_summary_hash("run123", "76561198000000000"),
            hashlib.sha256(b"run123:76561198000000000").hexdigest(),
        )
        self.assertEqual(
            services.parse_actual_lan_port("[00:00:04]: Lan Server Started on port: 10999\n"),
            10999,
        )
        self.assertIsNone(services.parse_actual_lan_port("no port line"))
        chosen = services.free_lan_udp_port()
        self.assertTrue(10998 <= chosen <= 11018)

    def test_udp_requires_matching_port_and_inode(self) -> None:
        table = "header\n1: 0100007F:2AF7 0 0 0 0 0 0 0 123\n"
        with patch.object(services, "_process_socket_inodes", return_value={"123"}) as owned, \
                patch.object(Path, "is_file", return_value=True), \
                patch.object(Path, "read_text", return_value=table):
            self.assertTrue(services.process_has_udp_port(42, 10999, 0))
            self.assertFalse(services.process_has_udp_port(42, 10998, 0))
            owned.return_value = {"456"}
            self.assertFalse(services.process_has_udp_port(42, 10999, 0))

    @unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux /proc socket tables")
    def test_live_proc_udp_socket(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("0.0.0.0", 0))
            port = sock.getsockname()[1]
            self.assertTrue(services.process_has_udp_port(os.getpid(), port, 1.0))
            self.assertFalse(services.process_has_udp_port(os.getpid(), 0, 0.1))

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


class PauseDiagnosticsTagTest(unittest.TestCase):
    class FakeLogs:
        def __init__(self) -> None:
            self.text = ""
            self.polls = 0
            self.pending: list[str] = []

        def poll_files(self) -> None:
            if self.pending:
                self.polls += 1
                if self.polls >= 2:
                    self.text += self.pending.pop(0)

        def joined(self) -> str:
            return self.text

    class FakeServer:
        def __init__(self, outputs: list[str]) -> None:
            self.logs = PauseDiagnosticsTagTest.FakeLogs()
            self.outputs = list(outputs)
            self.sent: list[str] = []
            self.alive_flag = True

        def alive(self) -> bool:
            return self.alive_flag

        def send_lua(self, code: str) -> None:
            self.sent.append(code)
            self.logs.text += 'RemoteCommandInput: "' + code.replace("\n", " ") + '"\n'
            match = re.search(r'local tag="([^"]+)"', code)
            tag = match.group(1) if match else "none"
            fields = self.outputs.pop(0)
            self.logs.pending.append(
                f"[dst] [00:00:01]: [lg_probe] TOKEN LG_PAUSE_DIAG tag={tag} "
                f"{fields}\t\n"
            )
            self.logs.polls = 0

    def test_unique_tag_ignores_console_echo_and_previous_output(self) -> None:
        full_false = (
            "has_debug_pause=true debug_paused=false has_set_server_paused=true "
            "has_is_server_paused=true has_get_server_paused=false server_paused=false "
            "is_server=true is_client=false is_admin=false is_dedicated=true is_hosting=true"
        )
        full_true = full_false.replace("debug_paused=false", "debug_paused=true")
        server = self.FakeServer([full_false, full_true])
        first = sim_pause_checks.collect_pause_diagnostics(server, timeout=2.0)
        second = sim_pause_checks.collect_pause_diagnostics(server, timeout=2.0)
        self.assertIsNotNone(first)
        self.assertIsNotNone(second)
        assert first is not None and second is not None
        self.assertNotEqual(first["tag"], second["tag"])
        self.assertEqual(first["debug_paused"], "false")
        self.assertEqual(second["debug_paused"], "true")
        self.assertTrue(second["tag"] in server.sent[1])
        self.assertNotIn(f"tag={first['tag']} ", server.sent[0])

    def test_resume_helper_sends_both_resume_paths(self) -> None:
        calls: list[str] = []

        class ResumeServer:
            logs = PauseDiagnosticsTagTest.FakeLogs()

            def alive(self) -> bool:
                return True

            def send_lua(self, code: str) -> None:
                calls.append(code)

        self.assertFalse(sim_pause_checks.resume_pause_safely(ResumeServer(), timeout=0.01))
        self.assertTrue(calls)
        self.assertIn("ToggleDebugPause", calls[0])
        self.assertIn("SetServerPaused(false)", calls[0])


class JoltStatusSourceTest(unittest.TestCase):
    RAW_STEPS = (30, 150, 300, 450, 600)
    STALL_STEPS = (30, 150, 300, 450, 450)

    @staticmethod
    def raw_line(steps: int, *, prefix: str = "[dst] ") -> str:
        return (
            f"{prefix}[native-sdk] [physics_jolt] status worlds=1 active=1 "
            f"steps={steps} substeps={steps + 3} bodies=256 destroyed=113 "
            "writes=5775 teleports=41 velocities=0 forces=0 contacts=218721 "
            "rays=0 ray_hits=0 aabbs=0 aabb_hits=0 refused=0 failed=0"
        )

    @staticmethod
    def spdlog_line(steps: int, *, prefix: str = "[dst] ") -> str:
        return (
            f"{prefix}[2026-12-26 17:55:47.803] [info] [native-sdk] "
            f"[physics_jolt] status worlds=1 active=1 steps={steps} "
            f"substeps={steps + 3} bodies=256 destroyed=113 writes=5775 "
            "teleports=41 velocities=0 forces=0 contacts=218721 rays=0 "
            "ray_hits=0 aabbs=0 aabb_hits=0 refused=0 failed=0"
        )

    @classmethod
    def status_text(cls, steps: tuple[int, ...], *, include_spdlog: bool = True) -> str:
        lines: list[str] = []
        for index, steps_value in enumerate(steps):
            prefix = "[dst] .....10.." if index == 2 else "[dst] "
            lines.append(cls.raw_line(steps_value, prefix=prefix))
            if include_spdlog:
                lines.append(cls.spdlog_line(steps_value, prefix="[dst] .....10.."))
        return "\n".join(lines) + "\n"

    @classmethod
    def common_text(cls, status_text: str) -> str:
        lines = [
            "[jolt_probe] TOKEN JOLT_SPAWNED",
            "[jolt_probe] TOKEN JOLT_CONTACT",
        ]
        for t in (0.5, 1.0, 1.5, 2.0, 2.5, 3.0, 3.5, 4.0):
            lines.append(f"[jolt_probe] TOKEN JOLT_POS y=4.9800 vy=0.0000 t={t:.2f}")
        lines.extend((
            "[native-sdk] loaded module: sdk.physics_jolt",
            "[native-sdk] [physics_jolt] installed",
            "[native-sdk] world registered",
            "[native-sdk] [physics_jolt] first step",
            "[native-sdk] [physics_jolt] world destroyed",
            "[native-sdk] [physics_jolt] shutdown",
        ))
        return "\n".join(lines) + "\n" + status_text

    def test_raw_stderr_source_ignores_spdlog_mirror_and_progress_prefix(self) -> None:
        text = self.status_text(self.RAW_STEPS)
        rows = jolt_helper.raw_jolt_status_rows(text)
        self.assertEqual([row[2] for row in rows], list(self.RAW_STEPS))
        self.assertEqual(run_live_acceptance.check_jolt_statuses(text), [])
        self.assertEqual(jolt_helper.check_common(self.common_text(text), "enabled"), [])

    def test_real_stall_counterexample_still_fails_both_paths(self) -> None:
        text = self.status_text(self.STALL_STEPS)
        self.assertEqual([row[2] for row in jolt_helper.raw_jolt_status_rows(text)],
                         list(self.STALL_STEPS))
        self.assertIn("late Jolt status steps are not strictly increasing",
                      run_live_acceptance.check_jolt_statuses(text))
        self.assertIn("late status steps are not increasing",
                      jolt_helper.check_common(self.common_text(text), "enabled"))

    def test_spdlog_only_output_cannot_supply_status_rows(self) -> None:
        text = "\n".join(self.spdlog_line(step) for step in self.RAW_STEPS) + "\n"
        self.assertEqual(jolt_helper.raw_jolt_status_rows(text), [])
        self.assertIn("too few Jolt status samples (0)",
                      run_live_acceptance.check_jolt_statuses(text))


class ProtectedSnapshotToolTest(unittest.TestCase):
    ACF_TEMPLATE = (
        '"AppWorkshop"\n'
        '{\n'
        '\t"TimeLastAppRan"\t\t"{last_app}"\n'
        '\t"TimeLastUpdated"\t\t"{last_updated}"\n'
        '\t"WorkshopItemsInstalled"\n'
        '\t{\n'
        '\t\t"3444078585"\n'
        '\t\t{\n'
        '\t\t\t"manifest"\t\t"{manifest}"\n'
        '\t\t\t"timeupdated"\t\t"2"\n'
        '\t\t\t"size"\t\t"3"\n'
        '\t\t}\n'
        '\t}\n'
        '\t"WorkshopItemDetails"\n'
        '\t{\n'
        '\t\t"3444078585"\n'
        '\t\t{\n'
        '\t\t\t"manifest"\t\t"{manifest}"\n'
        '\t\t}\n'
        '\t}\n'
        '}\n'
    )

    def setUp(self) -> None:
        tmp_obj = tempfile.TemporaryDirectory()
        self.addCleanup(tmp_obj.cleanup)
        self.tmp = Path(tmp_obj.name).resolve()
        self.game = self.tmp / "game"
        (self.game / "bin64").mkdir(parents=True)
        (self.game / "version.txt").write_text("768999\n")
        (self.game / "bin64" / "binary").write_bytes(b"game")
        self.workshop = self.tmp / "workshop"
        item = self.workshop / "3444078585"
        item.mkdir(parents=True)
        (item / "modmain.lua").write_text("return 1\n")
        self.klei = self.tmp / "klei"
        self.klei.mkdir()
        (self.klei / "save.txt").write_text("save")
        self.steam_home = self.tmp / "steam_home"
        self.steam_home.mkdir()
        (self.steam_home / "steam.pid").write_text("123")
        self.steam_install = self.tmp / "steam_install"
        for sub in ("logs", "userdata", "config"):
            (self.steam_install / sub).mkdir(parents=True)
        (self.steam_install / "logs" / "log.txt").write_text("log")
        (self.steam_install / "userdata" / "local.vdf").write_text('"x" "1"\n')
        (self.steam_install / "config" / "config.vdf").write_text('"x" "1"\n')
        self.acf = self.tmp / "appworkshop_322330.acf"
        self.write_acf()
        self.manifest = self.tmp / "appmanifest_322330.acf"
        self.manifest.write_text(
            '"AppState"\n{\n\t"buildid"\t\t"768999"\n}\n'
        )
        self.args = SimpleNamespace(
            real_game_dir=str(self.game),
            workshop_content_dir=str(self.workshop),
            klei_dir=str(self.klei),
            workshop_item_rel="3444078585",
            steam_home=str(self.steam_home),
            steam_install_dir=str(self.steam_install),
            appworkshop_acf=str(self.acf),
            appmanifest_acf=str(self.manifest),
            git_root=[],
            sandbox=[],
            tree=[],
            file_section=[],
        )

    def write_acf(self, *, last_app: str = "1798028566",
                  last_updated: str = "1798275281",
                  manifest: str = "111") -> None:
        text = (self.ACF_TEMPLATE
                .replace("{last_app}", last_app)
                .replace("{last_updated}", last_updated)
                .replace("{manifest}", manifest))
        self.acf.write_text(text)

    def test_identical_snapshots_pass_with_no_drift(self) -> None:
        base = snapshot_tool.build_snapshot(self.args)
        new = snapshot_tool.build_snapshot(self.args)
        report = snapshot_tool.compare_documents(base, new)
        self.assertTrue(report["strict_zero_ok"], report["failures"])
        self.assertFalse(report["steam_drift_detected"])
        self.assertEqual(report["changed_sections"], {})
        self.assertIn("acf_parsed", new["sections"])

    def test_no_steam_portable_snapshot_has_no_false_acf_change(self) -> None:
        args = copy.copy(self.args)
        args.steam_home = None
        args.steam_install_dir = None
        args.appworkshop_acf = None
        args.appmanifest_acf = None
        base = snapshot_tool.build_snapshot(args)
        new = snapshot_tool.build_snapshot(args)
        report = snapshot_tool.compare_documents(base, new)
        self.assertTrue(report["strict_zero_ok"], report["failures"])
        self.assertEqual(report["changed_sections"], {})
        self.assertNotIn("acf_parsed", new["sections"])

    def test_non_steam_change_and_incomplete_snapshot_fail(self) -> None:
        base = snapshot_tool.build_snapshot(self.args)
        (self.game / "bin64" / "binary").write_bytes(b"changed")
        new = snapshot_tool.build_snapshot(self.args)
        report = snapshot_tool.compare_documents(base, new)
        self.assertFalse(report["strict_zero_ok"])
        self.assertTrue(any("real_game_full" in item for item in report["failures"]))
        incomplete = copy.deepcopy(base)
        incomplete["completed"] = False
        with self.assertRaises(ValueError):
            snapshot_tool.compare_documents(incomplete, new)
        bad_args = copy.copy(self.args)
        bad_args.klei_dir = str(self.tmp / "missing_klei")
        with self.assertRaises(RuntimeError):
            snapshot_tool.build_snapshot(bad_args)

    def test_steam_log_drift_is_reported_not_hidden(self) -> None:
        base = snapshot_tool.build_snapshot(self.args)
        (self.steam_install / "logs" / "log.txt").write_text("log-changed")
        new = snapshot_tool.build_snapshot(self.args)
        report = snapshot_tool.compare_documents(base, new)
        self.assertTrue(report["strict_zero_ok"], report["failures"])
        self.assertTrue(report["steam_drift_detected"])
        self.assertIn("steam_install_logs_full", report["changed_sections"])
        self.assertIn("steam_install_logs_full", report["steam_drift"])
        strict = snapshot_tool.compare_documents(base, new, require_steam_clean=True)
        self.assertFalse(strict["strict_zero_ok"])

    def test_acf_time_and_workshop_item_checks(self) -> None:
        base = snapshot_tool.build_snapshot(self.args)
        self.write_acf(last_updated="1798275299")
        new = snapshot_tool.build_snapshot(self.args)
        report = snapshot_tool.compare_documents(base, new)
        self.assertTrue(report["strict_zero_ok"], report["failures"])
        self.assertTrue(any(c.get("kind") == "acf_summary_changed"
                            for c in report["acf_checks"]))
        self.write_acf(manifest="222")
        bad = snapshot_tool.build_snapshot(self.args)
        report = snapshot_tool.compare_documents(base, bad)
        self.assertFalse(report["strict_zero_ok"])
        self.assertTrue(any("WorkshopItemsInstalled" in f for f in report["failures"]))
        self.write_acf(last_app="1798028999")
        bad2 = snapshot_tool.build_snapshot(self.args)
        report = snapshot_tool.compare_documents(base, bad2)
        self.assertFalse(report["strict_zero_ok"])
        self.assertTrue(any("TimeLastAppRan" in f for f in report["failures"]))


class GdbGateTest(IsolationGuardBase):
    def setUp(self) -> None:
        super().setUp()
        if not Path(gate.GDB_BIN).is_file():
            self.skipTest("gdb binary unavailable for gate fixture")

    def make_gdb_plan(self) -> tuple[dict, Path, Path, Path]:
        plan = make_plan(self.sb)
        plan["scenario"] = "gdb_abort_live_01_unit"
        plan["role"] = "server_gdb_diag"
        evidence = self.sb["evidence"]
        outdir = evidence / "logs" / "gdb_abort" / "unit"
        home = outdir / "gdb-home"
        tmp = outdir / "gdb-tmp"
        for path in (outdir, home, tmp, home / ".config", home / ".cache",
                     home / ".local" / "share"):
            path.mkdir(parents=True, exist_ok=True)
        scenario = plan["scenario"]
        sysroot = evidence / gate.GDB_SYSROOT_REL[0] / gate.GDB_SYSROOT_REL[1] / scenario
        mapping: dict[str, dict[str, str]] = {}
        staged = Path(plan["staged_dist"])
        for guest, rel in (
            ("/proc/self/fd/11", "plugins/plugin_physics_jolt/libdj_backend.so"),
            ("/proc/self/fd/12", "plugins/plugin_physics_jolt/libJolt.so"),
        ):
            src = staged / rel
            dst = sysroot / guest.lstrip("/")
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(src.read_bytes())
            mapping[guest] = {"staged_rel": rel, "sha256": sha(src)}
        init_file = outdir / "gdb_init.txt"
        init_file.write_text(
            "\n".join(gate.gdb_init_lines(sysroot)) + "\n", encoding="utf-8")
        cmd_file = outdir / "gdb_commands.txt"
        lines: list[str] = []
        env = plan["env"]
        for key, value in sorted(env.items()):
            lines.append(f"set environment {key}={value}")
        for key in sorted((gate.GDB_ENV_KEYS | {"LINES", "COLUMNS"}) - set(env)):
            lines.append(f"unset environment {key}")
        lines.extend([
            "set $ev_seq = 0",
            "break 'fini()'",
            "commands",
            " silent",
            " set $ev_seq = $ev_seq + 1",
            r' printf "GDB_TRACE seq=%d event=fini thread=%d pc=%p\n", $ev_seq, $_thread, $pc',
            " bt 12",
            " continue",
            "end",
        ])
        for sig in ("SIGABRT", "SIGSEGV", "SIGBUS", "SIGILL", "SIGFPE"):
            lines.append(f"handle {sig} stop print nopass")
        for sig in ("SIGPIPE", "SIGUSR1", "SIGUSR2"):
            lines.append(f"handle {sig} nostop noprint pass")
        cmd_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
        gdb_env = {
            "HOME": str(home),
            "TMPDIR": str(tmp),
            "XDG_CONFIG_HOME": str(home / ".config"),
            "XDG_DATA_HOME": str(home / ".local" / "share"),
            "XDG_CACHE_HOME": str(home / ".cache"),
            "PATH": gate.GDB_ENV_PATH,
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "TERM": "dumb",
            "DEBUGINFOD_URLS": "",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
        }
        gdb_argv = [
            gate.GDB_BIN, "-q", "-nx", "-nh",
            "-ix", str(init_file), "-x", str(cmd_file),
            "--args", *plan["argv"],
        ]
        plan["gdb"] = {
            "strategy": "interactive_starti_stdin",
            "binary": gate.GDB_BIN,
            "cwd": plan["cwd"],
            "argv": gdb_argv,
            "env": gdb_env,
            "home": str(home),
            "tmpdir": str(tmp),
            "outdir": str(outdir),
            "init_file": str(init_file),
            "command_file": str(cmd_file),
            "sysroot": str(sysroot),
            "sysroot_mapping": mapping,
        }
        return plan, outdir, init_file, cmd_file

    def test_gdb_plan_positive(self) -> None:
        plan, _, _, _ = self.make_gdb_plan()
        plan_path = write_plan(self.tmp / "gdb_plan.json", plan)
        errors, info = gate.verify_plan(plan_path, self.snapshot)
        self.assertEqual(errors, [], errors)
        self.assertEqual(info["role"], "server_gdb_diag")
        self.assertIn("gdb", info)
        self.assertEqual(info["gdb"]["command_audit"]["breakpoint_count"], 1)
        self.assertEqual(info["gdb"]["sysroot_files"], 2)
        self.assertEqual(sorted(info["gdb"]["sysroot_mapping"]),
                         ["/proc/self/fd/11", "/proc/self/fd/12"])

    def test_gdb_plan_rejects_clobber_scenario_and_batch_argv(self) -> None:
        plan, _, _, _ = self.make_gdb_plan()
        plan["scenario"] = "live_01_cold_start_all_enabled"
        self.assertTrue(any("dedicated gdb_abort_*" in e for e in self.verify(plan)))
        plan, _, _, _ = self.make_gdb_plan()
        plan["gdb"]["argv"] = ["-batch" if a == "-nh" else a for a in plan["gdb"]["argv"]]
        self.assertTrue(any("gdb argv must be exact" in e for e in self.verify(plan)))

    def test_gdb_plan_rejects_forbidden_command_and_env_leak(self) -> None:
        plan, _, _, cmd_file = self.make_gdb_plan()
        with cmd_file.open("a", encoding="utf-8") as handle:
            handle.write("shell echo bypass\n")
        self.assertTrue(any("not allowlisted" in e for e in self.verify(plan)))
        plan, _, _, _ = self.make_gdb_plan()
        plan["gdb"]["env"]["LD_PRELOAD"] = "/tmp/bad.so"
        self.assertTrue(any("not allowlisted" in e and "LD_PRELOAD" in e
                            for e in self.verify(plan)))
        plan, _, _, _ = self.make_gdb_plan()
        plan["gdb"]["env"]["DEBUGINFOD_URLS"] = "https://debuginfod.ubuntu.com"
        self.assertTrue(any("DEBUGINFOD_URLS" in e for e in self.verify(plan)))

    def test_gdb_plan_rejects_init_drift_and_outside_outdir(self) -> None:
        plan, _, init_file, _ = self.make_gdb_plan()
        init_file.write_text("set debuginfod enabled on\n", encoding="utf-8")
        self.assertTrue(any("init file content" in e for e in self.verify(plan)))
        plan, outdir, _, _ = self.make_gdb_plan()
        plan["gdb"]["outdir"] = str(outdir.parent.parent / "elsewhere")
        self.assertTrue(any("gdb outdir" in e for e in self.verify(plan)))

    def test_gdb_plan_rejects_sysroot_drift_and_mapping_mismatch(self) -> None:
        plan, outdir, init_file, _ = self.make_gdb_plan()
        plan["gdb"]["sysroot_mapping"]["/proc/self/fd/11"]["sha256"] = "0" * 64
        self.assertTrue(any("sysroot mapping target hash mismatch" in e
                            for e in self.verify(plan)))
        plan, outdir, init_file, _ = self.make_gdb_plan()
        sysroot = Path(plan["gdb"]["sysroot"])
        (sysroot / "proc" / "self" / "fd" / "13").write_bytes(b"extra")
        self.assertTrue(any("proc/self/fd entries" in e for e in self.verify(plan)))
        plan, outdir, init_file, _ = self.make_gdb_plan()
        sysroot = Path(plan["gdb"]["sysroot"])
        (sysroot / "proc" / "self" / "fd" / "11").unlink()
        self.fixture_link(Path(plan["staged_dist"]) / "plugins/plugin_physics_jolt/libdj_backend.so",
                          sysroot / "proc" / "self" / "fd" / "11")
        errors = self.verify(plan)
        self.assertTrue(any("symlink" in e for e in errors), errors)
        plan, outdir, init_file, _ = self.make_gdb_plan()
        plan["gdb"]["sysroot"] = str(outdir / "gdb-sysroot")
        self.assertTrue(any("gdb sysroot must be" in e for e in self.verify(plan)))
        plan, outdir, init_file, _ = self.make_gdb_plan()
        init_file.write_text(
            "\n".join(gate.GDB_INIT_LINES) + "\n", encoding="utf-8")
        self.assertTrue(any("init file content" in e for e in self.verify(plan)))


class ForkSaveBindingTest(unittest.TestCase):
    def _log(self, *, session: str = "ABC123", snapshot: str = "0000000003",
             child_pid: str = "4242", exit_pid: str | None = None,
             poll_order: str = "normal", serializations: list[str] | None = None) -> str:
        exit_pid = exit_pid or child_pid
        serial_lines = serializations or [f"Serializing world: session/{session}/{snapshot}"]
        serial_log = "\n".join(serial_lines)
        running = "TOKEN SVC_POLL_STATUS status=running"
        idle = "TOKEN SVC_POLL_STATUS status=idle"
        completed = "TOKEN SVC_POLL_COMPLETED status=idle"
        if poll_order == "reverse":
            poll_block = f"{idle}\n{completed}\n{running}"
        else:
            poll_block = f"{running}\n{idle}\n{completed}"
        return (
            "TOKEN SVC_WORLD_READY sim_post_init\n"
            f"TOKEN SVC_WORLD_SESSION id={session}\n"
            "TOKEN SVC_FORK_SAVE_BEGIN pre_poll=idle\n"
            f"[fork_save] forked child {child_pid} for save\n"
            "[fork_save] SaveGame result: parent\n"
            "[fork_save] SaveGame result: child\n"
            "[fork_save] parent: SaveGame deferred, waiting for child process\n"
            f"{running}\n"
            "TOKEN SVC_FORK_SAVE_RETURN ok=true poll=running err=none\n"
            f"{serial_log}\n"
            "[fork_save] child save complete, exiting\n"
            f"[fork_save] child {exit_pid} exited with status 0\n"
            "[fork_save] parent: child finished, running postsave\n"
            f"{poll_block}\n"
            "TOKEN SVC_FORK_SAVE_CALLBACK poll=idle done=true\n"
        )

    def test_begin_callback_window_binds_exact_async_snapshot(self) -> None:
        text = self._log() + (
            "[00:00:18]: Serializing world: session/ABC123/0000000004\n"
            "[00:00:18]: Serializing world: session/ABC123/0000000005\n"
        )
        binding, errors = services.analyze_fork_save_window(text)
        self.assertEqual(errors, [])
        self.assertEqual(binding["session"], "ABC123")
        self.assertEqual(binding["snapshot"], "0000000003")
        self.assertEqual(binding["child_pid"], "4242")

    def test_window_rejects_child_pid_mismatch_and_poll_order(self) -> None:
        binding, errors = services.analyze_fork_save_window(
            self._log(child_pid="1111", exit_pid="2222"))
        self.assertEqual(binding["child_pid"], "1111")
        self.assertTrue(any("same PID" in e for e in errors), errors)
        _, errors = services.analyze_fork_save_window(self._log(poll_order="reverse"))
        self.assertTrue(any("poll_running must precede poll_idle" in e for e in errors), errors)

    def test_window_requires_unique_serialization(self) -> None:
        text = self._log(serializations=[
            "Serializing world: session/ABC123/0000000003",
            "Serializing world: session/ABC123/0000000004",
        ])
        _, errors = services.analyze_fork_save_window(text)
        self.assertTrue(any("exactly one Serializing world" in e for e in errors), errors)

    def test_window_accepts_poll_completed_before_parent_finished(self) -> None:
        text = (
            "TOKEN SVC_WORLD_SESSION id=ABC123\n"
            "TOKEN SVC_FORK_SAVE_BEGIN pre_poll=idle\n"
            "[fork_save] forked child 4242 for save\n"
            "[fork_save] SaveGame result: parent\n"
            "[fork_save] parent: SaveGame deferred, waiting for child process\n"
            "TOKEN SVC_POLL_STATUS status=running\n"
            "TOKEN SVC_FORK_SAVE_RETURN ok=true poll=running err=none\n"
            "Serializing world: session/ABC123/0000000003\n"
            "[fork_save] child save complete, exiting\n"
            "[fork_save] child 4242 exited with status 0\n"
            "TOKEN SVC_POLL_STATUS status=idle\n"
            "TOKEN SVC_POLL_COMPLETED status=idle\n"
            "[fork_save] parent: child finished, running postsave\n"
            "TOKEN SVC_FORK_SAVE_CALLBACK poll=idle done=true\n"
        )
        binding, errors = services.analyze_fork_save_window(text)
        self.assertEqual(errors, [])
        self.assertEqual(binding["snapshot"], "0000000003")

    def test_preserve_restore_persist_tree_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            evidence = root / "evidence"
            state = root / "state"
            evidence.mkdir()
            state.mkdir()
            isolation.init_marker(evidence, "evidence", {"purpose": "unit"})
            isolation.init_marker(state, "state", {"purpose": "unit"})
            source = state / "persist"
            (source / "DoNotStarveTogether" / "LiveForkSave" / "Master" / "save").mkdir(
                parents=True)
            snap = source / "DoNotStarveTogether" / "LiveForkSave" / "Master" / "save" / "0000000003"
            snap.write_bytes(b"local savedata" + b"\x01" * 2048)
            preserved = evidence / "logs" / "fork_save_persist_preserved"
            manifest, errors = services.copy_persist_tree_no_links(
                source, preserved, evidence)
            self.assertEqual(errors, [])
            self.assertEqual(len(manifest), 1)
            self.assertEqual(
                manifest["DoNotStarveTogether/LiveForkSave/Master/save/0000000003"]["sha256"],
                hashlib.sha256(snap.read_bytes()).hexdigest(),
            )
            snap.write_bytes(b"shutdown overwrote")
            errors = services.restore_persist_tree_no_links(
                preserved, source, evidence, state)
            self.assertEqual(errors, [])
            self.assertEqual(snap.read_bytes(),
                             b"local savedata" + b"\x01" * 2048)

    def test_reload_wrong_same_session_snapshot_number_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            save = root / "DoNotStarveTogether" / "LiveForkSave" / "Master" / "save"
            session_dir = save / "session" / "ABC123"
            session_dir.mkdir(parents=True)
            snap = session_dir / "0000000003"
            snap.write_bytes(b"local savedata" + b"\0" * 2048)
            (session_dir / "0000000003.meta").write_text("meta")
            (save / "shardindex").write_text("index")
            (save / "shardindex_time").write_text("time")
            digest = hashlib.sha256(snap.read_bytes()).hexdigest()
            loaded, errors = services.verify_reload_loaded_world(
                "Loading world: session/ABC123/0000000003\n",
                persist_root=root, cluster="LiveForkSave",
                expected_session="ABC123", expected_snapshot="0000000003",
                expected_snapshot_sha256=digest,
            )
            self.assertEqual(errors, [])
            self.assertEqual(loaded["snapshot"], "0000000003")
            self.assertEqual(loaded["snapshot_sha256"], digest)
            # Same session, different snapshot number must be rejected as a
            # misload even though the file is absent/might exist later.
            _, errors = services.verify_reload_loaded_world(
                "Loading world: session/ABC123/0000000004\n",
                persist_root=root, cluster="LiveForkSave",
                expected_session="ABC123", expected_snapshot="0000000003",
                expected_snapshot_sha256=digest,
            )
            self.assertTrue(
                any("different snapshot is a failure" in e and "0000000004" in e
                    for e in errors),
                errors,
            )
            _, errors = services.verify_reload_loaded_world(
                "Loading world: session/OTHER/0000000003\n",
                persist_root=root, cluster="LiveForkSave",
                expected_session="ABC123", expected_snapshot="0000000003",
                expected_snapshot_sha256=digest,
            )
            self.assertTrue(any("!= expected ABC123" in e for e in errors), errors)


class ShutdownLogRegressionTest(unittest.TestCase):
    """Old live_01 info crash must stay rejected; fixed shutdown must retain stderr."""

    OLD_CRASH_LOG = (
        "[native-sdk] [physics_jolt] shutdown worlds=1 active=0 steps=1255 "
        "substeps=1316 bodies=202 destroyed=94 writes=4776 teleports=34 "
        "velocities=0 forces=0 contacts=105772 rays=0 ray_hits=0 aabbs=0 "
        "aabb_hits=0 refused=0 failed=0\n"
        "pure virtual method called\n"
        "terminate called without an active exception\n"
    )
    FIXED_LOG = (
        "[native-sdk] [physics_jolt] shutdown worlds=1 active=0 steps=1255 "
        "substeps=1316 bodies=202 destroyed=94 writes=4776 teleports=34 "
        "velocities=0 forces=0 contacts=105772 rays=0 ray_hits=0 aabbs=0 "
        "aabb_hits=0 refused=0 failed=0\n"
        "[2026-12-26 20:41:59.500] [info] [native-sdk] [physics_jolt] shutdown "
        "worlds=1 active=0 steps=1255\n"
        "[native-sdk] host shutdown complete: session closed\n"
        "[2026-12-26 20:41:59.501] [info] [native-sdk] host shutdown complete: session closed\n"
    )

    def test_old_live01_info_crash_log_is_rejected(self) -> None:
        errors = run_live_acceptance.verify_host_shutdown_lifecycle(
            self.OLD_CRASH_LOG, require_jolt_stderr=True)
        self.assertTrue(any("host shutdown complete" in e for e in errors), errors)
        self.assertTrue(any("pure virtual" in e for e in errors), errors)
        self.assertTrue(any("terminate called" in e for e in errors), errors)
        self.assertFalse(any("physics_jolt shutdown" in e for e in errors), errors)

    def test_fixed_shutdown_log_retains_stderr_and_passes(self) -> None:
        errors = run_live_acceptance.verify_host_shutdown_lifecycle(
            self.FIXED_LOG, require_jolt_stderr=True)
        self.assertEqual(errors, [], errors)

    def test_timestamped_spdlog_mirror_is_not_raw_stderr(self) -> None:
        mirror_only = (
            "[2026-12-26 20:41:59.500] [info] [native-sdk] [physics_jolt] shutdown "
            "worlds=1 active=0\n"
            "[2026-12-26 20:41:59.501] [info] [native-sdk] host shutdown complete: "
            "session closed\n"
        )
        errors = run_live_acceptance.verify_host_shutdown_lifecycle(
            mirror_only, require_jolt_stderr=True)
        self.assertTrue(any("host shutdown complete" in e for e in errors), errors)
        self.assertTrue(any("physics_jolt shutdown" in e for e in errors), errors)

    def test_missing_jolt_shutdown_stderr_is_rejected(self) -> None:
        text = "[native-sdk] host shutdown complete: session closed\n"
        errors = run_live_acceptance.verify_host_shutdown_lifecycle(
            text, require_jolt_stderr=True)
        self.assertEqual(
            errors, ["missing raw stderr physics_jolt shutdown marker"], errors)


if __name__ == "__main__":
    unittest.main()
